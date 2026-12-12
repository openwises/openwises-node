package metering

import (
	"bytes"
	"encoding/json"
)

// Usage is one request's token counts by billing rate.
type Usage struct {
	Input        int64 `json:"input"`
	Output       int64 `json:"output"`
	CacheRead    int64 `json:"cache_read"`
	CacheWrite5m int64 `json:"cache_write_5m"`
	CacheWrite1h int64 `json:"cache_write_1h"`
}

func maxI(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// merge keeps the larger of each count (upstreams report cumulative values).
func (u *Usage) merge(v Usage) {
	u.Input = maxI(u.Input, v.Input)
	u.Output = maxI(u.Output, v.Output)
	u.CacheRead = maxI(u.CacheRead, v.CacheRead)
	u.CacheWrite5m = maxI(u.CacheWrite5m, v.CacheWrite5m)
	u.CacheWrite1h = maxI(u.CacheWrite1h, v.CacheWrite1h)
}

// Tokens is the total of all counts.
func (u Usage) Tokens() int64 {
	return u.Input + u.Output + u.CacheRead + u.CacheWrite5m + u.CacheWrite1h
}

type rawUsage struct {
	// Anthropic Messages
	InputTokens              *int64 `json:"input_tokens"`
	OutputTokens             *int64 `json:"output_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	CacheCreation            *struct {
		Ephemeral5m int64 `json:"ephemeral_5m_input_tokens"`
		Ephemeral1h int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	// OpenAI Chat Completions
	PromptTokens        *int64 `json:"prompt_tokens"`
	CompletionTokens    *int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	// OpenAI Responses (input_tokens/output_tokens shared with Anthropic)
	InputTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

func nz(p *int64) int64 {
	if p == nil || *p < 0 {
		return 0
	}
	return *p
}

// usageOf converts one usage object. openAIInput says the input count
// includes cached tokens (OpenAI shapes) rather than excluding them
// (Anthropic).
func usageOf(r *rawUsage) (Usage, bool) {
	if r == nil {
		return Usage{}, false
	}
	var u Usage
	switch {
	case r.PromptTokens != nil || r.CompletionTokens != nil:
		cached := int64(0)
		if r.PromptTokensDetails != nil {
			cached = r.PromptTokensDetails.CachedTokens
		}
		u.Input = maxI(nz(r.PromptTokens)-cached, 0)
		u.CacheRead = maxI(cached, 0)
		u.Output = nz(r.CompletionTokens)
	case r.InputTokensDetails != nil:
		cached := r.InputTokensDetails.CachedTokens
		u.Input = maxI(nz(r.InputTokens)-cached, 0)
		u.CacheRead = maxI(cached, 0)
		u.Output = nz(r.OutputTokens)
	case r.InputTokens != nil || r.OutputTokens != nil || r.CacheReadInputTokens != nil || r.CacheCreationInputTokens != nil:
		u.Input = nz(r.InputTokens)
		u.Output = nz(r.OutputTokens)
		u.CacheRead = nz(r.CacheReadInputTokens)
		if r.CacheCreation != nil && r.CacheCreation.Ephemeral5m+r.CacheCreation.Ephemeral1h > 0 {
			u.CacheWrite5m = maxI(r.CacheCreation.Ephemeral5m, 0)
			u.CacheWrite1h = maxI(r.CacheCreation.Ephemeral1h, 0)
		} else {
			u.CacheWrite5m = nz(r.CacheCreationInputTokens)
		}
	default:
		return Usage{}, false
	}
	return u, true
}

// respDoc is the subset of a non-streamed response (any of the three API
// shapes) or of one stream event that metering reads.
type respDoc struct {
	ID       string    `json:"id"`
	Type     string    `json:"type"`
	Model    string    `json:"model"`
	Usage    *rawUsage `json:"usage"`
	Message  *respDoc  `json:"message"`  // Anthropic message_start
	Response *respDoc  `json:"response"` // OpenAI Responses events
	Delta    *struct {
		Text        string `json:"text"`
		PartialJSON string `json:"partial_json"`
		Thinking    string `json:"thinking"`
		Content     string `json:"content"`
	} `json:"delta"`
	Choices []struct {
		Delta *struct {
			Content          *string         `json:"content"`
			ReasoningContent *string         `json:"reasoning_content"`
			ToolCalls        json.RawMessage `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
}

// ParseResponse reads a complete (non-streamed) response body: its usage,
// response id and served model. ok is false when the body carries no
// usage object.
func ParseResponse(body []byte) (u Usage, id, model string, ok bool) {
	var d respDoc
	if json.Unmarshal(bytes.TrimSpace(body), &d) != nil {
		return Usage{}, "", "", false
	}
	if d.Response != nil { // a Responses "response.completed" body
		d = *d.Response
	}
	u, ok = usageOf(d.Usage)
	return u, d.ID, d.Model, ok
}

// streamState accumulates SSE events of one streamed response.
type streamState struct {
	buf       []byte
	usage     Usage
	sawUsage  bool
	final     bool
	id, model string
	// deltaBytes counts output text streamed since the last usage report
	// that included an output count (the estimate base for a cut stream).
	deltaBytes int64
}

// maxEventBuffer bounds one buffered SSE event; a larger one is skipped.
const maxEventBuffer = 4 << 20

// feed consumes stream bytes; it returns true when at least one complete
// event was processed.
func (s *streamState) feed(p []byte) bool {
	s.buf = append(s.buf, p...)
	progressed := false
	for {
		i := bytes.IndexByte(s.buf, '\n')
		if i < 0 {
			if len(s.buf) > maxEventBuffer {
				s.buf = s.buf[:0]
			}
			return progressed
		}
		line := bytes.TrimRight(s.buf[:i], "\r")
		s.buf = s.buf[i+1:]
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := bytes.TrimSpace(line[5:])
		if len(data) == 0 || data[0] != '{' {
			continue
		}
		s.event(data)
		progressed = true
	}
}

func (s *streamState) setID(id, model string) {
	if s.id == "" && id != "" {
		s.id = id
	}
	if model != "" {
		s.model = model
	}
}

func (s *streamState) report(r *rawUsage, final bool) {
	u, ok := usageOf(r)
	if !ok {
		return
	}
	s.sawUsage = true
	if u.Output > s.usage.Output {
		s.deltaBytes = 0
	}
	s.usage.merge(u)
	if final {
		s.final = true
	}
}

func (s *streamState) event(data []byte) {
	var d respDoc
	if json.Unmarshal(data, &d) != nil {
		return
	}
	switch d.Type {
	case "message_start": // Anthropic
		if d.Message != nil {
			s.setID(d.Message.ID, d.Message.Model)
			s.report(d.Message.Usage, false)
		}
		return
	case "message_delta": // Anthropic: cumulative final counts
		s.report(d.Usage, true)
		return
	case "content_block_delta":
		if d.Delta != nil {
			s.deltaBytes += int64(len(d.Delta.Text) + len(d.Delta.PartialJSON) + len(d.Delta.Thinking))
		}
		return
	case "response.created", "response.in_progress":
		if d.Response != nil {
			s.setID(d.Response.ID, d.Response.Model)
		}
		return
	case "response.completed", "response.incomplete", "response.failed":
		if d.Response != nil {
			s.setID(d.Response.ID, d.Response.Model)
			s.report(d.Response.Usage, true)
		}
		return
	}
	if len(d.Type) > len("response.") && d.Type[:len("response.")] == "response." {
		var x struct {
			Delta string `json:"delta"`
		}
		if json.Unmarshal(data, &x) == nil {
			s.deltaBytes += int64(len(x.Delta))
		}
		return
	}
	// OpenAI Chat Completions chunk
	s.setID(d.ID, d.Model)
	for _, c := range d.Choices {
		if c.Delta == nil {
			continue
		}
		if c.Delta.Content != nil {
			s.deltaBytes += int64(len(*c.Delta.Content))
		}
		if c.Delta.ReasoningContent != nil {
			s.deltaBytes += int64(len(*c.Delta.ReasoningContent))
		}
		s.deltaBytes += int64(len(c.Delta.ToolCalls))
	}
	if d.Usage != nil {
		s.report(d.Usage, true)
	}
}

// EstimateTokens is the conservative token estimate for n bytes of text
// (3 bytes per token: CJK text is about one token per 3-byte character,
// English about four characters per token).
func EstimateTokens(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return (n + 2) / 3
}

// current is the best known usage: reported counts, with output not yet
// reported estimated from streamed text. estimated is true unless the
// upstream sent its final counts.
func (s *streamState) current(requestInputEstimate int64) (Usage, bool) {
	u := s.usage
	if s.final {
		return u, false
	}
	u.Output += EstimateTokens(s.deltaBytes)
	if u.Input+u.CacheRead+u.CacheWrite5m+u.CacheWrite1h == 0 {
		// no input count yet (OpenAI streams report usage only at the end):
		// the upstream has billed the prompt regardless.
		u.Input = requestInputEstimate
	}
	return u, true
}
