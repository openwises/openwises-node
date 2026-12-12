package storage

import (
	"fmt"
	"regexp"
	"strings"
)

// This file is the schema-equivalence toolkit of the M1 storage layer:
// one logical schema model, a parser that reads the ACKed DDL text into
// the model, and a generator that renders the model back out per
// dialect. Equivalence between the SQLite and PostgreSQL forms of a
// schema is asserted on the parsed model (tables, columns, logical
// types, nullability, key/unique structure, indexes), so the two
// dialects can never silently drift apart.
//
// The parser intentionally covers the DDL subset the platform schemas
// use (CREATE TABLE with named constraints, CREATE [UNIQUE] INDEX with
// an optional WHERE predicate). It is a structural reader for review
// texts, not a general SQL grammar.

// Column is one logical table column.
type Column struct {
	Name    string
	Type    string // TypeText or TypeInt
	NotNull bool
}

// Constraint is one named table constraint. Bodies of CHECK constraints
// are dialect-specific enforcement text (regex match in PostgreSQL,
// typeof/GLOB storage-class checks in SQLite) and are deliberately not
// part of the model: equivalence pins the constraint name set and kind,
// and the executable SQLite text carries the real bodies.
type Constraint struct {
	Name       string
	Kind       string // "pk", "unique", "fk", "check"
	Columns    []string
	RefTable   string   // fk only
	RefColumns []string // fk only
}

// Table is one logical table: ordered columns plus named constraints.
type Table struct {
	Name        string
	Columns     []Column
	Constraints []Constraint
}

// Index is one logical index; Where is the whitespace-normalized
// partial-index predicate ("" for a plain index).
type Index struct {
	Name    string
	Table   string
	Unique  bool
	Columns []string
	Where   string
}

// Schema is a whole logical schema.
type Schema struct {
	Tables  []Table
	Indexes []Index
}

// Table returns the named table or nil.
func (s *Schema) Table(name string) *Table {
	for i := range s.Tables {
		if s.Tables[i].Name == name {
			return &s.Tables[i]
		}
	}
	return nil
}

// Index returns the named index or nil.
func (s *Schema) Index(name string) *Index {
	for i := range s.Indexes {
		if s.Indexes[i].Name == name {
			return &s.Indexes[i]
		}
	}
	return nil
}

// Constraint returns the named constraint of a table or nil.
func (t *Table) Constraint(name string) *Constraint {
	for i := range t.Constraints {
		if t.Constraints[i].Name == name {
			return &t.Constraints[i]
		}
	}
	return nil
}

// PhysicalType maps a logical type onto a dialect's column type.
func PhysicalType(logical string, d Dialect) string {
	switch logical {
	case TypeText:
		return "TEXT"
	case TypeInt:
		if d == DialectPostgres {
			return "BIGINT"
		}
		return "INTEGER"
	}
	return logical
}

func logicalType(physical string) (string, error) {
	switch strings.ToUpper(physical) {
	case "TEXT":
		return TypeText, nil
	case "INTEGER", "BIGINT", "INT", "INT8":
		return TypeInt, nil
	}
	return "", fmt.Errorf("storage: unmapped physical type %q", physical)
}

var (
	createTableRe = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"?(\w+)"?\s*\((.*)\)$`)
	createIndexRe = regexp.MustCompile(`(?is)^CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?"?(\w+)"?\s+ON\s+"?(\w+)"?\s*\(([^)]*)\)\s*(?:WHERE\s+(.+))?$`)
)

// ParseDDL reads DDL text (one role/dialect block of the ACKed schema
// texts) into the logical model.
func ParseDDL(text string) (*Schema, error) {
	out := &Schema{}
	for _, stmt := range splitStatements(text) {
		trimmed := strings.TrimSpace(stmt)
		if trimmed == "" {
			continue
		}
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "CREATE TABLE"):
			t, err := parseCreateTable(trimmed)
			if err != nil {
				return nil, err
			}
			out.Tables = append(out.Tables, *t)
		case strings.HasPrefix(upper, "CREATE UNIQUE INDEX"), strings.HasPrefix(upper, "CREATE INDEX"):
			ix, err := parseCreateIndex(trimmed)
			if err != nil {
				return nil, err
			}
			out.Indexes = append(out.Indexes, *ix)
		default:
			return nil, fmt.Errorf("storage: unsupported DDL statement %.40q", trimmed)
		}
	}
	return out, nil
}

// splitStatements splits on semicolons at paren depth 0 outside string
// literals (CHECK bodies contain commas and parentheses but never a
// bare semicolon in the schemas this package handles).
func splitStatements(text string) []string {
	var stmts []string
	depth := 0
	inStr := false
	start := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if inStr {
			if c == '\'' {
				if i+1 < len(text) && text[i+1] == '\'' {
					i++
				} else {
					inStr = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inStr = true
		case '(':
			depth++
		case ')':
			depth--
		case ';':
			if depth == 0 {
				stmts = append(stmts, text[start:i])
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(text[start:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

// splitTopLevel splits a CREATE TABLE body on commas at paren depth 0
// outside string literals.
func splitTopLevel(body string) []string {
	var parts []string
	depth := 0
	inStr := false
	start := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inStr {
			if c == '\'' {
				if i+1 < len(body) && body[i+1] == '\'' {
					i++
				} else {
					inStr = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inStr = true
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, body[start:i])
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(body[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

// parenGroup returns the contents of the first parenthesized group at
// or after offset in s.
func parenGroup(s string, offset int) (string, error) {
	open := strings.Index(s[offset:], "(")
	if open < 0 {
		return "", fmt.Errorf("storage: no parenthesized group in %.40q", s)
	}
	open += offset
	depth := 0
	inStr := false
	for i := open; i < len(s); i++ {
		c := s[i]
		if inStr {
			if c == '\'' {
				inStr = false
			}
			continue
		}
		switch c {
		case '\'':
			inStr = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[open+1 : i], nil
			}
		}
	}
	return "", fmt.Errorf("storage: unbalanced parentheses in %.40q", s)
}

func nameList(group string) []string {
	var out []string
	for _, part := range strings.Split(group, ",") {
		name := strings.Trim(strings.TrimSpace(part), `"`)
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func parseCreateTable(stmt string) (*Table, error) {
	m := createTableRe.FindStringSubmatch(stmt)
	if m == nil {
		return nil, fmt.Errorf("storage: cannot parse CREATE TABLE %.60q", stmt)
	}
	t := &Table{Name: m[1]}
	for _, item := range splitTopLevel(m[2]) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		fields := strings.Fields(item)
		upper := strings.ToUpper(item)
		switch {
		case strings.HasPrefix(upper, "CONSTRAINT"):
			name := fields[1]
			rest := item[strings.Index(item, name)+len(name):]
			c, err := parseConstraint(name, rest)
			if err != nil {
				return nil, err
			}
			t.Constraints = append(t.Constraints, *c)
		case strings.HasPrefix(upper, "PRIMARY KEY"), strings.HasPrefix(upper, "UNIQUE"),
			strings.HasPrefix(upper, "FOREIGN KEY"), strings.HasPrefix(upper, "CHECK"):
			c, err := parseConstraint("", item)
			if err != nil {
				return nil, err
			}
			t.Constraints = append(t.Constraints, *c)
		default:
			col, err := parseColumn(item, fields)
			if err != nil {
				return nil, err
			}
			t.Columns = append(t.Columns, *col)
		}
	}
	return t, nil
}

func parseColumn(item string, fields []string) (*Column, error) {
	if len(fields) < 2 {
		return nil, fmt.Errorf("storage: cannot parse column %.40q", item)
	}
	typ, err := logicalType(fields[1])
	if err != nil {
		return nil, err
	}
	return &Column{
		Name:    strings.Trim(fields[0], `"`),
		Type:    typ,
		NotNull: strings.Contains(strings.ToUpper(item), "NOT NULL"),
	}, nil
}

func parseConstraint(name, rest string) (*Constraint, error) {
	rest = strings.TrimSpace(rest)
	upper := strings.ToUpper(rest)
	c := &Constraint{Name: name}
	switch {
	case strings.HasPrefix(upper, "PRIMARY KEY"):
		c.Kind = "pk"
		g, err := parenGroup(rest, len("PRIMARY KEY"))
		if err != nil {
			return nil, err
		}
		c.Columns = nameList(g)
	case strings.HasPrefix(upper, "UNIQUE"):
		c.Kind = "unique"
		g, err := parenGroup(rest, len("UNIQUE"))
		if err != nil {
			return nil, err
		}
		c.Columns = nameList(g)
	case strings.HasPrefix(upper, "FOREIGN KEY"):
		c.Kind = "fk"
		g, err := parenGroup(rest, len("FOREIGN KEY"))
		if err != nil {
			return nil, err
		}
		c.Columns = nameList(g)
		refAt := strings.Index(upper, "REFERENCES")
		if refAt < 0 {
			return nil, fmt.Errorf("storage: fk without REFERENCES %.40q", rest)
		}
		refFields := strings.Fields(rest[refAt+len("REFERENCES"):])
		if len(refFields) == 0 {
			return nil, fmt.Errorf("storage: fk without target %.40q", rest)
		}
		c.RefTable = strings.Trim(refFields[0], `"`)
		g, err = parenGroup(rest, refAt)
		if err != nil {
			return nil, err
		}
		c.RefColumns = nameList(g)
	case strings.HasPrefix(upper, "CHECK"):
		c.Kind = "check"
	default:
		return nil, fmt.Errorf("storage: unsupported constraint %.40q", rest)
	}
	return c, nil
}

func parseCreateIndex(stmt string) (*Index, error) {
	m := createIndexRe.FindStringSubmatch(stmt)
	if m == nil {
		return nil, fmt.Errorf("storage: cannot parse CREATE INDEX %.60q", stmt)
	}
	ix := &Index{
		Name:    m[2],
		Table:   m[3],
		Unique:  strings.TrimSpace(m[1]) != "",
		Columns: nameList(m[4]),
	}
	if m[5] != "" {
		ix.Where = strings.Join(strings.Fields(m[5]), " ")
	}
	return ix, nil
}

// GenerateDDL renders the structural projection of a schema in one
// dialect: tables with columns (physical types, nullability) and the
// pk/unique/fk constraints, plus all indexes. CHECK constraint bodies
// are dialect enforcement text and are not generated; their names and
// kinds live in the model and are pinned by the equivalence tests
// against the ACKed texts. Parsing GenerateDDL output back and
// comparing it with the source model (minus checks) is the round-trip
// the tests assert.
func GenerateDDL(s *Schema, d Dialect) string {
	var b strings.Builder
	for _, t := range s.Tables {
		fmt.Fprintf(&b, "CREATE TABLE %s (\n", t.Name)
		var lines []string
		for _, col := range t.Columns {
			line := "  " + col.Name + " " + PhysicalType(col.Type, d)
			if col.NotNull {
				line += " NOT NULL"
			}
			lines = append(lines, line)
		}
		for _, c := range t.Constraints {
			switch c.Kind {
			case "pk":
				lines = append(lines, fmt.Sprintf("  CONSTRAINT %s PRIMARY KEY (%s)", c.Name, strings.Join(c.Columns, ", ")))
			case "unique":
				lines = append(lines, fmt.Sprintf("  CONSTRAINT %s UNIQUE (%s)", c.Name, strings.Join(c.Columns, ", ")))
			case "fk":
				lines = append(lines, fmt.Sprintf("  CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s (%s)", c.Name, strings.Join(c.Columns, ", "), c.RefTable, strings.Join(c.RefColumns, ", ")))
			}
		}
		b.WriteString(strings.Join(lines, ",\n"))
		b.WriteString("\n);\n\n")
	}
	for _, ix := range s.Indexes {
		unique := ""
		if ix.Unique {
			unique = "UNIQUE "
		}
		fmt.Fprintf(&b, "CREATE %sINDEX %s ON %s (%s)", unique, ix.Name, ix.Table, strings.Join(ix.Columns, ", "))
		if ix.Where != "" {
			fmt.Fprintf(&b, " WHERE %s", ix.Where)
		}
		b.WriteString(";\n")
	}
	return b.String()
}
