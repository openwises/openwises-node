package instanceweb

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"unicode/utf8"
)

// Port of im.py (support messaging data layer, IM layer B) and
// im_routes.install: operator admins <-> their users, one thread per end
// user. User-side handlers resolve the thread from the portal session
// only (portalUser, which rejects tombstoned "deleted" users like
// Python's _portal_user); admin-side handlers use needAdmin. Admins can
// still open, read and answer the thread of a tombstoned user, as in
// Python (_admin_thread only checks that the users row exists).

const miscIMMaxBody = 4000

// miscIMError is im.IMError (its message is returned verbatim, untranslated).
type miscIMError struct{ msg string }

func (e miscIMError) Error() string { return e.msg }

func init() {
	registerRoutes(
		route{methods("GET"), exact("/portal/messages"), (*App).miscPortalMessages},
		route{methods("GET"), exact("/portal/messages/poll"), (*App).miscPortalPoll},
		route{methods("POST"), exact("/portal/messages/send"), (*App).miscPortalSend},
		route{methods("GET"), exact("/admin/messages"), (*App).miscAdminInbox},
		route{methods("GET"), exact("/admin/messages/unread"), (*App).miscAdminUnread},
		route{methods("GET"), pattern("/admin/messages/{user_id}"), (*App).miscAdminThread},
		route{methods("GET"), pattern("/admin/messages/{user_id}/poll"), (*App).miscAdminPoll},
		route{methods("POST"), pattern("/admin/messages/{user_id}/send"), (*App).miscAdminSend},
	)
}

// ---------- im.py ----------

// miscIMThread mirrors im.get_or_create_thread.
func (a *App) miscIMThread(ctx context.Context, c *sql.Conn, userID any) (map[string]any, error) {
	row, err := connRow(ctx, c, "SELECT * FROM im_threads WHERE user_id=?", userID)
	if err != nil || row != nil {
		return row, err
	}
	now := a.nowUnix()
	res, err := c.ExecContext(ctx, "INSERT INTO im_threads(user_id, created_at, last_at) VALUES(?,?,?)", userID, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return connRow(ctx, c, "SELECT * FROM im_threads WHERE id=?", id)
}

// miscIMPost mirrors im.post_message.
func (a *App) miscIMPost(ctx context.Context, c *sql.Conn, threadID any, sender, body string) (int64, error) {
	if sender != "admin" && sender != "user" {
		return 0, miscIMError{"发信方无效"}
	}
	body = admStrip(body)
	if body == "" {
		return 0, miscIMError{"消息不能为空"}
	}
	if utf8.RuneCountInString(body) > miscIMMaxBody {
		return 0, miscIMError{"消息太长"}
	}
	now := a.nowUnix()
	res, err := c.ExecContext(ctx, "INSERT INTO im_messages(thread_id, sender, body, created_at) VALUES(?,?,?,?)",
		threadID, sender, body, now)
	if err != nil {
		return 0, err
	}
	mid, _ := res.LastInsertId()
	// Sending a reply does not prove delivery of preceding peer messages.
	if _, err := c.ExecContext(ctx, "UPDATE im_threads SET last_at=?, last_sender=? WHERE id=?", now, sender, threadID); err != nil {
		return 0, err
	}
	return mid, nil
}

// miscIMHistory mirrors im.history(c, thread_id, after_id, limit=200).
func miscIMHistory(ctx context.Context, c *sql.Conn, threadID any, after int64) ([]map[string]any, error) {
	rows, err := c.QueryContext(ctx, "SELECT * FROM im_messages WHERE thread_id=? AND id>? ORDER BY id ASC LIMIT ?",
		threadID, after, 200)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

// miscIMMarkSeen mirrors im.mark_seen (the watermark never moves back).
func miscIMMarkSeen(ctx context.Context, c *sql.Conn, threadID any, side string, through int64) error {
	if (side != "admin" && side != "user") || through < 0 {
		return miscIMError{"Invalid read watermark"}
	}
	col := "user_seen_id"
	if side == "admin" {
		col = "admin_seen_id"
	}
	_, err := c.ExecContext(ctx, "UPDATE im_threads SET "+col+"=MAX("+col+", COALESCE((SELECT MAX(id) "+
		"FROM im_messages WHERE thread_id=? AND id<=?),0)) WHERE id=?", threadID, through, threadID)
	return err
}

func miscLastID(rows []map[string]any) int64 {
	if len(rows) == 0 {
		return 0
	}
	return usrInt(rows[len(rows)-1]["id"])
}

// ---------- im_routes.py ----------

// miscSecure mirrors im_routes.secure.
func miscSecure(resp *response) *response {
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("X-Robots-Tag", "noindex, nofollow")
	return resp
}

func miscIMJSON(status int, v any) *response { return miscSecure(jsonResponse(status, v)) }

func miscIMErrJSON(status int, msg string) *response {
	m := NewOMap()
	m.Set("error", msg)
	return miscIMJSON(status, m)
}

func miscIMMessages(rows []map[string]any) *OMap {
	list := make([]any, 0, len(rows))
	for _, r := range rows {
		m := NewOMap()
		m.Set("id", r["id"])
		m.Set("sender", r["sender"])
		m.Set("body", r["body"])
		m.Set("at", r["created_at"])
		list = append(list, m)
	}
	out := NewOMap()
	out.Set("messages", list)
	return out
}

func miscIMSent(mid int64) *response {
	m := NewOMap()
	m.Set("ok", true)
	m.Set("id", mid)
	return miscIMJSON(200, m)
}

// GET /portal/messages
func (a *App) miscPortalMessages(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	c := r.Context()
	var rows []map[string]any
	err = a.usrTx(c, func(conn *sql.Conn) error {
		t, err := a.miscIMThread(c, conn, u["id"])
		if err != nil {
			return err
		}
		if rows, err = miscIMHistory(c, conn, t["id"], 0); err != nil {
			return err
		}
		return miscIMMarkSeen(c, conn, t["id"], "user", miscLastID(rows))
	})
	if err != nil {
		return nil, err
	}
	resp, err := a.render(r, "portal_messages", s, map[string]any{"u": u, "rows": asList(rows), "last_id": miscLastID(rows)})
	if err != nil {
		return nil, err
	}
	return miscSecure(resp), nil
}

// GET /portal/messages/poll
func (a *App) miscPortalPoll(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, _, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return miscIMErrJSON(401, "login required"), nil
	}
	c := r.Context()
	var rows []map[string]any
	err = a.usrTx(c, func(conn *sql.Conn) error {
		t, err := a.miscIMThread(c, conn, u["id"])
		if err != nil {
			return err
		}
		after, err := miscAfter(r)
		if err != nil {
			return err
		}
		if rows, err = miscIMHistory(c, conn, t["id"], after); err != nil {
			return err
		}
		if len(rows) > 0 {
			return miscIMMarkSeen(c, conn, t["id"], "user", miscLastID(rows))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return miscIMJSON(200, miscIMMessages(rows)), nil
}

// POST /portal/messages/send
func (a *App) miscPortalSend(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return miscIMErrJSON(401, "login required"), nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	body, _ := formGet(form, "body")
	mid, bad, err := a.miscIMSend(r.Context(), r, u["id"], "user", body)
	if err != nil || bad != nil {
		return bad, err
	}
	if v, _ := formGet(form, "ajax"); v != "" {
		return miscIMSent(mid), nil
	}
	return redirectResponse("/portal/messages", 303), nil
}

// miscIMSend runs get_or_create_thread + post_message in one transaction.
// An IMError is answered (400) inside Python's `with db()` block, so the
// thread row it created is still committed.
func (a *App) miscIMSend(ctx context.Context, r *http.Request, userID any, sender, body string) (int64, *response, error) {
	var mid int64
	var imErr miscIMError
	err := a.usrTx(ctx, func(conn *sql.Conn) error {
		t, err := a.miscIMThread(ctx, conn, userID)
		if err != nil {
			return err
		}
		mid, err = a.miscIMPost(ctx, conn, t["id"], sender, body)
		if errors.As(err, &imErr) {
			return nil
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	if imErr.msg != "" {
		// live im_routes: {"error": web._emsg(request, e)} (translated)
		return 0, miscIMErrJSON(400, a.tr(r, imErr.msg)), nil
	}
	return mid, nil, nil
}

// GET /admin/messages
func (a *App) miscAdminInbox(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	rows, err := a.Store.Rows(r.Context(), "SELECT t.*, u.username, u.status AS user_status, "+
		"(SELECT body FROM im_messages WHERE thread_id=t.id ORDER BY id DESC LIMIT 1) AS last_body, "+
		"(SELECT COUNT(*) FROM im_messages m WHERE m.thread_id=t.id AND m.sender='user' "+
		" AND m.id>t.admin_seen_id) AS unread "+
		"FROM im_threads t JOIN users u ON u.id=t.user_id "+
		"ORDER BY t.last_at DESC, t.id DESC")
	if err != nil {
		return nil, err
	}
	page, err := a.render(r, "admin_messages", s, map[string]any{"rows": asList(rows)})
	if err != nil {
		return nil, err
	}
	return miscSecure(page), nil
}

// GET /admin/messages/unread
func (a *App) miscAdminUnread(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	if _, resp := a.needAdmin(r); resp != nil {
		return miscIMErrJSON(401, "admin required"), nil
	}
	row, err := a.Store.Row(r.Context(), "SELECT COUNT(*) AS n FROM im_messages m JOIN im_threads t ON t.id=m.thread_id "+
		"WHERE m.sender='user' AND m.id>t.admin_seen_id")
	if err != nil {
		return nil, err
	}
	m := NewOMap()
	m.Set("total", row["n"])
	return miscIMJSON(200, m), nil
}

// miscAdminPeer mirrors _admin_thread's users lookup.
func miscAdminPeer(ctx context.Context, c *sql.Conn, userID int64) (map[string]any, error) {
	return connRow(ctx, c, "SELECT * FROM users WHERE id=?", userID)
}

// GET /admin/messages/{user_id}
func (a *App) miscAdminThread(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	uid, bad := admPathInt(p["user_id"], "user_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	var peer map[string]any
	var rows []map[string]any
	err := a.usrTx(c, func(conn *sql.Conn) error {
		var err error
		if peer, err = miscAdminPeer(c, conn, uid); err != nil || peer == nil {
			return err
		}
		t, err := a.miscIMThread(c, conn, uid)
		if err != nil {
			return err
		}
		if rows, err = miscIMHistory(c, conn, t["id"], 0); err != nil {
			return err
		}
		return miscIMMarkSeen(c, conn, t["id"], "admin", miscLastID(rows))
	})
	if err != nil {
		return nil, err
	}
	if peer == nil {
		return textResponse(404, "Not found"), nil
	}
	page, err := a.render(r, "admin_message_thread", s, map[string]any{"peer": peer, "rows": asList(rows),
		"last_id": miscLastID(rows)})
	if err != nil {
		return nil, err
	}
	return miscSecure(page), nil
}

// GET /admin/messages/{user_id}/poll
func (a *App) miscAdminPoll(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	uid, bad := admPathInt(p["user_id"], "user_id")
	if bad != nil {
		return bad, nil
	}
	if _, resp := a.needAdmin(r); resp != nil {
		return miscIMErrJSON(401, "admin required"), nil
	}
	c := r.Context()
	var peer map[string]any
	var rows []map[string]any
	err := a.usrTx(c, func(conn *sql.Conn) error {
		var err error
		if peer, err = miscAdminPeer(c, conn, uid); err != nil || peer == nil {
			return err
		}
		t, err := a.miscIMThread(c, conn, uid)
		if err != nil {
			return err
		}
		after, err := miscAfter(r)
		if err != nil {
			return err
		}
		if rows, err = miscIMHistory(c, conn, t["id"], after); err != nil {
			return err
		}
		if len(rows) > 0 {
			return miscIMMarkSeen(c, conn, t["id"], "admin", miscLastID(rows))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if peer == nil {
		return miscIMErrJSON(404, "not found"), nil
	}
	return miscIMJSON(200, miscIMMessages(rows)), nil
}

// POST /admin/messages/{user_id}/send
func (a *App) miscAdminSend(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	uid, bad := admPathInt(p["user_id"], "user_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	c := r.Context()
	peer, err := a.Store.Row(c, "SELECT * FROM users WHERE id=?", uid)
	if err != nil {
		return nil, err
	}
	if peer == nil {
		return textResponse(404, "Not found"), nil
	}
	body, _ := formGet(form, "body")
	mid, badResp, err := a.miscIMSend(c, r, uid, "admin", body)
	if err != nil || badResp != nil {
		return badResp, err
	}
	if v, _ := formGet(form, "ajax"); v != "" {
		return miscIMSent(mid), nil
	}
	return redirectResponse("/admin/messages/"+strconv.FormatInt(uid, 10), 303), nil
}
