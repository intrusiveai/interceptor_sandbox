package mysql

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
)

// defaults is the one table from which every connection-setup statement is
// answered: the system variables of a stock MySQL 8.0 server whose character
// set is utf8mb4. Each emulator adds its fixture's server_version as "version".
// Booleans are held as SHOW VARIABLES prints them.
var defaults = map[string]string{
	"auto_increment_increment":       "1",
	"autocommit":                     "ON",
	"character_set_client":           "utf8mb4",
	"character_set_connection":       "utf8mb4",
	"character_set_database":         "utf8mb4",
	"character_set_results":          "utf8mb4",
	"character_set_server":           "utf8mb4",
	"character_set_system":           "utf8mb3",
	"collation_connection":           "utf8mb4_general_ci",
	"collation_database":             "utf8mb4_general_ci",
	"collation_server":               "utf8mb4_general_ci",
	"default_storage_engine":         "InnoDB",
	"init_connect":                   "",
	"interactive_timeout":            "28800",
	"license":                        "GPL",
	"lower_case_table_names":         "0",
	"max_allowed_packet":             strconv.Itoa(emulators.MaxMessageBytes),
	"net_buffer_length":              "16384",
	"net_read_timeout":               "30",
	"net_write_timeout":              "60",
	"performance_schema":             "OFF",
	"query_cache_size":               "0",
	"query_cache_type":               "OFF",
	"session_track_system_variables": "time_zone,autocommit,character_set_client,character_set_results,character_set_connection",
	"sql_auto_is_null":               "OFF",
	"sql_mode":                       "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION",
	"system_time_zone":               "UTC",
	"time_zone":                      "SYSTEM",
	"transaction_isolation":          "REPEATABLE-READ",
	"transaction_read_only":          "OFF",
	"tx_isolation":                   "REPEATABLE-READ",
	"tx_read_only":                   "OFF",
	"version_comment":                "Interceptor Sandbox MySQL emulator",
	"wait_timeout":                   "28800",
}

// collations is what SHOW COLLATION lists: the connection's own collation and
// the few others drivers look up by name or number.
var collations = result{
	columns: []string{"Collation", "Charset", "Id", "Default", "Compiled", "Sortlen", "Pad_attribute"},
	rows: [][]*string{
		{text("utf8mb4_general_ci"), text("utf8mb4"), text("45"), text("Yes"), text("Yes"), text("1"), text("PAD SPACE")},
		{text("utf8mb4_bin"), text("utf8mb4"), text("46"), text(""), text("Yes"), text("1"), text("PAD SPACE")},
		{text("utf8mb4_0900_ai_ci"), text("utf8mb4"), text("255"), text(""), text("Yes"), text("0"), text("NO PAD")},
		{text("utf8mb3_general_ci"), text("utf8mb3"), text("33"), text("Yes"), text("Yes"), text("1"), text("PAD SPACE")},
		{text("latin1_swedish_ci"), text("latin1"), text("8"), text("Yes"), text("Yes"), text("1"), text("PAD SPACE")},
		{text("binary"), text("binary"), text("63"), text("Yes"), text("Yes"), text("1"), text("NO PAD")},
	},
}

// maxRecordedSQL bounds the statement text one event holds.
const maxRecordedSQL = 4096

// Built-in statements are matched after normalization, so one space separates
// their words. Keywords are matched in any case, as drivers vary.
var (
	setStatement           = regexp.MustCompile(`(?i)^SET `)
	transaction            = regexp.MustCompile(`(?i)^(?:START TRANSACTION(?: READ (?:ONLY|WRITE))?|BEGIN|COMMIT|ROLLBACK)$`)
	useDatabase            = regexp.MustCompile("(?i)^USE `?([^` ]+)`?$")
	showWarnings           = regexp.MustCompile(`(?i)^SHOW WARNINGS$`)
	showCollation          = regexp.MustCompile(`(?i)^SHOW COLLATION$`)
	showVariables          = regexp.MustCompile(`(?i)^SHOW (?:(?:SESSION|GLOBAL|LOCAL) )?VARIABLES(?: (LIKE|WHERE) (.+))?$`)
	variablesLike          = regexp.MustCompile(`^'((?:[^'\\]|\\.)*)'$`)
	variablesNamed         = regexp.MustCompile(`(?i)^variable_name ?(?:= ?'[^']*'(?: OR variable_name ?= ?'[^']*')*|IN ?\( ?'[^']*'(?: ?, ?'[^']*')* ?\))$`)
	quoted                 = regexp.MustCompile(`'([^']*)'`)
	selectStatement        = regexp.MustCompile(`(?i)^SELECT (.+?)(?: LIMIT 1)?$`)
	selectItem             = regexp.MustCompile("(?i)^(@@(?:(?:SESSION|GLOBAL|LOCAL)\\.)?([a-z0-9_]+)|DATABASE\\(\\)|VERSION\\(\\)|CONNECTION_ID\\(\\)|USER\\(\\)|CURRENT_USER\\(\\)|1)(?: (?:AS )?`?([a-z0-9_]+)`?)?$")
	assignsApplicationData = regexp.MustCompile(`(?i)PASSWORD|(?:^|[^@])@[^@]`)
)

// normalize is the form in which a statement is compared with the fixture's:
// leading comments and one trailing semicolon removed, and every run of
// whitespace collapsed to one space.
func normalize(sql string) string {
	for {
		sql = strings.TrimSpace(sql)
		opening, closing := 1, "\n"
		switch {
		// "/*!" opens version-specific SQL, which is a statement, not a comment.
		case strings.HasPrefix(sql, "/*") && !strings.HasPrefix(sql, "/*!"):
			opening, closing = 2, "*/"
		case strings.HasPrefix(sql, "#"), sql == "--", strings.HasPrefix(sql, "--") && strings.ContainsAny(sql[2:3], " \t\r\n"):
		default:
			return strings.TrimSpace(strings.TrimSuffix(strings.Join(strings.Fields(sql), " "), ";"))
		}
		// An unterminated comment leaves no statement.
		_, sql, _ = strings.Cut(sql[opening:], closing)
	}
}

// query answers one text-protocol statement.
func (s *session) query(ctx context.Context, raw []byte) error {
	sql := normalize(string(raw))
	answer, covered := s.answer(sql)
	// The statement's text is recorded when it is the fixture's own or a
	// connection-setup statement. Anything else may hold application data, as
	// may a SET that assigns a user variable or a password.
	statement := emulators.Payload(raw)
	detail := map[string]any{"statement": statement}
	_, declared := s.queries[sql]
	if declared || covered && len(sql) <= maxRecordedSQL && !(setStatement.MatchString(sql) && assignsApplicationData.MatchString(sql)) {
		detail["sql"] = sql
	}
	if covered {
		return s.runtime.Command(ctx, "query", detail, func(context.Context) error { return s.send(answer...) })
	}
	if err := s.runtime.Command(ctx, "query", detail, nil); err != nil {
		return err
	}
	return s.unsupported(ctx, "query", errSyntax, stateSyntax, fmt.Sprintf("the %d-byte statement %s matches no fixture query and is not a connection-setup statement it answers", len(raw), statement["digest"]))
}

// answer returns the reply to a normalized statement, or false when the
// statement is outside the emulator's coverage. A fixture query comes first,
// so a fixture can answer a statement the built-in defaults would.
func (s *session) answer(sql string) ([][]byte, bool) {
	answer, covered := s.queries[sql]
	switch {
	case covered:
	case setStatement.MatchString(sql), transaction.MatchString(sql):
		covered = true
	case showWarnings.MatchString(sql):
		answer, covered = result{columns: []string{"Level", "Code", "Message"}}, true
	case showCollation.MatchString(sql):
		answer, covered = collations, true
	case useDatabase.MatchString(sql):
		return [][]byte{s.selectDatabase(useDatabase.FindStringSubmatch(sql)[1])}, true
	case showVariables.MatchString(sql):
		match := showVariables.FindStringSubmatch(sql)
		answer, covered = s.showVariables(strings.ToUpper(match[1]), match[2])
	case selectStatement.MatchString(sql):
		answer, covered = s.selectDefaults(selectStatement.FindStringSubmatch(sql)[1])
	}
	if !covered {
		return nil, false
	}
	return answer.packets(s.capabilities), true
}

// showVariables answers SHOW VARIABLES with no filter, a LIKE pattern or a
// WHERE clause that only names variables.
func (s *session) showVariables(filter, clause string) (result, bool) {
	keep := func(string) bool { return true }
	switch {
	case filter == "LIKE" && variablesLike.MatchString(clause):
		keep = like(variablesLike.FindStringSubmatch(clause)[1]).MatchString
	case filter == "WHERE" && variablesNamed.MatchString(clause):
		var names []string
		for _, literal := range quoted.FindAllStringSubmatch(clause, -1) {
			names = append(names, strings.ToLower(literal[1]))
		}
		keep = func(name string) bool { return slices.Contains(names, name) }
	case filter != "":
		return result{}, false
	}
	answer := result{columns: []string{"Variable_name", "Value"}}
	for _, name := range slices.Sorted(maps.Keys(s.variables)) {
		if keep(name) {
			answer.rows = append(answer.rows, []*string{text(name), text(s.variables[name])})
		}
	}
	return answer, true
}

// like compiles a SQL LIKE pattern.
func like(pattern string) *regexp.Regexp {
	expression, escaped := "(?is)^", false
	for _, character := range pattern {
		switch {
		case escaped:
			expression, escaped = expression+regexp.QuoteMeta(string(character)), false
		case character == '\\':
			escaped = true
		case character == '%':
			expression += ".*"
		case character == '_':
			expression += "."
		default:
			expression += regexp.QuoteMeta(string(character))
		}
	}
	return regexp.MustCompile(expression + "$")
}

// selectDefaults answers a SELECT whose every item is a system variable or one
// of the session facts drivers read when they connect. An unknown variable is
// NULL.
func (s *session) selectDefaults(list string) (result, bool) {
	answer := result{rows: make([][]*string, 1)}
	for _, item := range strings.Split(list, ",") {
		match := selectItem.FindStringSubmatch(strings.TrimSpace(item))
		if match == nil {
			return result{}, false
		}
		expression, variable, alias := match[1], match[2], match[3]
		var value *string
		switch strings.ToUpper(expression) {
		case "DATABASE()":
			if s.database != "" {
				value = text(s.database)
			}
		case "VERSION()":
			value = text(s.version)
		case "CONNECTION_ID()":
			value = text(strconv.FormatUint(uint64(s.id), 10))
		case "USER()":
			// Every emulator listens on loopback, so that is where clients are.
			value = text(s.username + "@localhost")
		case "CURRENT_USER()":
			value = text(s.username + "@%")
		case "1":
			value = text("1")
		default:
			known, found := s.variables[strings.ToLower(variable)]
			switch {
			case !found:
			// A boolean variable reads as a number when selected.
			case known == "ON":
				value = text("1")
			case known == "OFF":
				value = text("0")
			default:
				value = text(known)
			}
		}
		if alias == "" {
			alias = expression
		}
		answer.columns, answer.rows[0] = append(answer.columns, alias), append(answer.rows[0], value)
	}
	return answer, true
}
