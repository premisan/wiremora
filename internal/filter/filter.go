package filter

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/premisan/wiremora/internal/dissect"
)

// Context provides optional session metadata and lazy raw-byte loader to the filter evaluator.
type Context struct {
	SessionState string
	SessionHost  string
	ReadRaw      func() []byte
}

// Expr is a compiled display filter expression.
type Expr struct {
	raw  string
	root node
}

type node interface {
	eval(p *dissect.Packet, ctx Context) bool
}

// Compile parses a Wireshark-inspired display filter string into a reusable Expr.
func Compile(raw string) (*Expr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &Expr{raw: ""}, nil
	}
	toks, err := tokenize(raw)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	root, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos].val)
	}
	return &Expr{raw: raw, root: root}, nil
}

// Match returns true if the packet matches the compiled filter.
func (e *Expr) Match(p *dissect.Packet, ctx Context) bool {
	if e == nil || e.root == nil {
		return true
	}
	return e.root.eval(p, ctx)
}

type tokKind int

const (
	tokWord tokKind = iota
	tokString
	tokOp
	tokLParen
	tokRParen
	tokAnd
	tokOr
	tokNot
)

type token struct {
	kind tokKind
	val  string
}

func tokenize(s string) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		c := s[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		switch {
		case c == '(':
			out = append(out, token{tokLParen, "("})
			i++
		case c == ')':
			out = append(out, token{tokRParen, ")"})
			i++
		case c == '!' && (i+1 >= len(s) || s[i+1] != '='):
			out = append(out, token{tokNot, "!"})
			i++
		case i+1 < len(s) && s[i:i+2] == "&&":
			out = append(out, token{tokAnd, "&&"})
			i += 2
		case i+1 < len(s) && s[i:i+2] == "||":
			out = append(out, token{tokOr, "||"})
			i += 2
		case i+1 < len(s) && (s[i:i+2] == "==" || s[i:i+2] == "!=" || s[i:i+2] == ">=" || s[i:i+2] == "<="):
			out = append(out, token{tokOp, s[i : i+2]})
			i += 2
		case c == '>' || c == '<' || c == '=':
			if c == '=' {
				out = append(out, token{tokOp, "=="})
			} else {
				out = append(out, token{tokOp, string(c)})
			}
			i++
		case c == '"' || c == '\'':
			quote := c
			i++
			start := i
			for i < len(s) && s[i] != quote {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				i++
			}
			if i >= len(s) {
				return nil, fmt.Errorf("unterminated string literal")
			}
			out = append(out, token{tokString, s[start:i]})
			i++
		default:
			start := i
			for i < len(s) && !unicode.IsSpace(rune(s[i])) && !strings.ContainsRune("()=!<>|&", rune(s[i])) {
				i++
			}
			word := s[start:i]
			lower := strings.ToLower(word)
			switch lower {
			case "and":
				out = append(out, token{tokAnd, "and"})
			case "or":
				out = append(out, token{tokOr, "or"})
			case "not":
				out = append(out, token{tokNot, "not"})
			case "contains", "matches":
				out = append(out, token{tokOp, lower})
			default:
				out = append(out, token{tokWord, word})
			}
		}
	}
	return out, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) peek() (token, bool) {
	if p.pos >= len(p.toks) {
		return token{}, false
	}
	return p.toks[p.pos], true
}

func (p *parser) next() token {
	t := p.toks[p.pos]
	p.pos++
	return t
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != tokOr {
			break
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &binNode{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != tokAnd {
			break
		}
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &binNode{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (node, error) {
	tok, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("unexpected end of filter expression")
	}
	if tok.kind == tokNot {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &notNode{inner: inner}, nil
	}
	if tok.kind == tokLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		closeTok, ok := p.peek()
		if !ok || closeTok.kind != tokRParen {
			return nil, fmt.Errorf("expected closing ')'")
		}
		p.next()
		return inner, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	tok, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("expected field or protocol")
	}
	// Shorthand: `contains "foo"` searches payload/info
	if tok.kind == tokOp && tok.val == "contains" {
		p.next()
		rhs, ok := p.peek()
		if !ok || (rhs.kind != tokWord && rhs.kind != tokString) {
			return nil, fmt.Errorf("expected value after 'contains'")
		}
		p.next()
		return &cmpNode{field: "any", op: "contains", val: rhs.val}, nil
	}

	if tok.kind != tokWord && tok.kind != tokString {
		return nil, fmt.Errorf("unexpected token %q", tok.val)
	}
	lhs := p.next()

	if nextTok, ok := p.peek(); ok && nextTok.kind == tokOp {
		op := p.next().val
		rhs, ok := p.peek()
		if !ok || (rhs.kind != tokWord && rhs.kind != tokString) {
			return nil, fmt.Errorf("expected value after operator %q", op)
		}
		p.next()
		return &cmpNode{field: strings.ToLower(lhs.val), op: op, val: rhs.val}, nil
	}

	return &bareNode{term: strings.ToLower(lhs.val)}, nil
}

type binNode struct {
	op    string
	left  node
	right node
}

func (n *binNode) eval(p *dissect.Packet, ctx Context) bool {
	if n.op == "and" {
		return n.left.eval(p, ctx) && n.right.eval(p, ctx)
	}
	return n.left.eval(p, ctx) || n.right.eval(p, ctx)
}

type notNode struct{ inner node }

func (n *notNode) eval(p *dissect.Packet, ctx Context) bool {
	return !n.inner.eval(p, ctx)
}

type bareNode struct{ term string }

func (n *bareNode) eval(p *dissect.Packet, ctx Context) bool {
	t := n.term
	switch t {
	case "tcp":
		return p.Transport == "TCP" || strings.EqualFold(p.Protocol, "TCP")
	case "udp":
		return p.Transport == "UDP" || strings.EqualFold(p.Protocol, "UDP")
	case "http":
		return p.HTTP != nil || strings.EqualFold(p.Protocol, "HTTP")
	case "dns":
		return p.DNS != nil || strings.EqualFold(p.Protocol, "DNS")
	case "tls", "ssl", "https":
		return p.TLS != nil || strings.EqualFold(p.Protocol, "TLS")
	case "ws", "websocket":
		return strings.EqualFold(p.Protocol, "WS")
	case "icmp", "icmpv6":
		return strings.EqualFold(p.Transport, "ICMP") || strings.EqualFold(p.Transport, "ICMPv6")
	case "arp":
		return strings.EqualFold(p.Protocol, "ARP")
	case "ssh":
		return strings.EqualFold(p.Protocol, "SSH")
	case "syslog":
		return strings.EqualFold(p.Protocol, "SYSLOG")
	case "anomaly", "anomalies", "error", "errors":
		return len(p.Anomalies) > 0
	case "retrans", "retransmission":
		return p.TCP != nil && p.TCP.IsRetrans
	case "syn":
		return p.TCP != nil && p.TCP.Flags&0x02 != 0
	case "fin":
		return p.TCP != nil && p.TCP.Flags&0x01 != 0
	case "rst", "reset":
		return p.TCP != nil && p.TCP.Flags&0x04 != 0
	case "marked", "mark", "bookmark", "bookmarked":
		return p.Marked
	default:
		// Check protocol match or general text match in IP/Info/Payload/Host
		if strings.EqualFold(p.Protocol, t) || strings.EqualFold(p.Transport, t) {
			return true
		}
		return strings.Contains(strings.ToLower(p.SrcIP), t) ||
			strings.Contains(strings.ToLower(p.DstIP), t) ||
			strings.Contains(strings.ToLower(p.Info), t) ||
			strings.Contains(strings.ToLower(p.PayloadText), t) ||
			strings.Contains(strings.ToLower(ctx.SessionHost), t)
	}
}

type cmpNode struct {
	field string
	op    string
	val   string
}

func (n *cmpNode) eval(p *dissect.Packet, ctx Context) bool {
	switch n.field {
	case "ip", "ip.addr":
		return matchStr(p.SrcIP, n.op, n.val) || matchStr(p.DstIP, n.op, n.val)
	case "ip.src", "src", "src.ip":
		return matchStr(p.SrcIP, n.op, n.val)
	case "ip.dst", "dst", "dst.ip":
		return matchStr(p.DstIP, n.op, n.val)
	case "port", "tcp.port", "udp.port":
		if n.field == "tcp.port" && p.Transport != "TCP" {
			return false
		}
		if n.field == "udp.port" && p.Transport != "UDP" {
			return false
		}
		return matchNum(int(p.SrcPort), n.op, n.val) || matchNum(int(p.DstPort), n.op, n.val)
	case "src.port", "tcp.srcport", "udp.srcport":
		return matchNum(int(p.SrcPort), n.op, n.val)
	case "dst.port", "tcp.dstport", "udp.dstport":
		return matchNum(int(p.DstPort), n.op, n.val)
	case "proto", "protocol":
		return matchStr(p.Protocol, n.op, n.val) || matchStr(p.Transport, n.op, n.val)
	case "stream", "session", "tcp.stream", "session.id":
		return matchNum(p.SessionID, n.op, n.val)
	case "state", "session.state":
		return matchStr(ctx.SessionState, n.op, n.val)
	case "phase", "session.phase":
		return matchStr(p.SessionPhase, n.op, n.val)
	case "len", "frame.len", "length":
		return matchNum(p.OriginalLen, n.op, n.val)
	case "payload.len":
		return matchNum(p.PayloadLen, n.op, n.val)
	case "frame.number", "id":
		return matchNum(p.ID, n.op, n.val)
	case "time", "reltime", "frame.time_relative":
		return matchFloat(p.RelTimeSec, n.op, n.val)
	case "tcp.flags.syn":
		return p.TCP != nil && matchBool(p.TCP.Flags&0x02 != 0, n.op, n.val)
	case "tcp.flags.ack":
		return p.TCP != nil && matchBool(p.TCP.Flags&0x10 != 0, n.op, n.val)
	case "tcp.flags.fin":
		return p.TCP != nil && matchBool(p.TCP.Flags&0x01 != 0, n.op, n.val)
	case "tcp.flags.rst":
		return p.TCP != nil && matchBool(p.TCP.Flags&0x04 != 0, n.op, n.val)
	case "tcp.flags.psh":
		return p.TCP != nil && matchBool(p.TCP.Flags&0x08 != 0, n.op, n.val)
	case "http.status", "http.response.code":
		return p.HTTP != nil && !p.HTTP.IsRequest && matchNum(p.HTTP.StatusCode, n.op, n.val)
	case "http.method", "http.request.method":
		return p.HTTP != nil && p.HTTP.IsRequest && matchStr(p.HTTP.Method, n.op, n.val)
	case "http.uri", "http.request.uri":
		return p.HTTP != nil && p.HTTP.IsRequest && matchStr(p.HTTP.URI, n.op, n.val)
	case "http.host", "host":
		if p.HTTP != nil && p.HTTP.Host != "" {
			return matchStr(p.HTTP.Host, n.op, n.val)
		}
		return matchStr(ctx.SessionHost, n.op, n.val)
	case "dns.qry", "dns.qry.name":
		if p.DNS == nil {
			return false
		}
		return matchStr(strings.Join(p.DNS.Questions, " "), n.op, n.val)
	case "tls.sni", "tls.handshake.extensions_server_name":
		return p.TLS != nil && matchStr(p.TLS.SNI, n.op, n.val)
	case "info":
		return matchStr(p.Info, n.op, n.val)
	case "payload", "data", "body":
		if matchStr(p.PayloadText, n.op, n.val) {
			return true
		}
		raw := p.Raw
		if raw == nil && p.PayloadLen > 0 && ctx.ReadRaw != nil {
			raw = ctx.ReadRaw()
		}
		if len(raw) == 0 {
			return false
		}
		return matchStr(string(raw[min(p.PayloadOffset, len(raw)):]), n.op, n.val)
	case "any":
		if matchStr(p.Info, n.op, n.val) || matchStr(p.PayloadText, n.op, n.val) {
			return true
		}
		raw := p.Raw
		if raw == nil && ctx.ReadRaw != nil {
			raw = ctx.ReadRaw()
		}
		if len(raw) == 0 {
			return false
		}
		return matchStr(string(raw), n.op, n.val)
	default:
		return false
	}
}

func matchStr(actual, op, target string) bool {
	a := strings.ToLower(actual)
	b := strings.ToLower(target)
	switch op {
	case "==":
		return a == b
	case "!=":
		return a != b
	case "contains":
		return strings.Contains(a, b)
	default:
		return false
	}
}

func matchNum(actual int, op, target string) bool {
	v, err := strconv.Atoi(target)
	if err != nil {
		return false
	}
	switch op {
	case "==":
		return actual == v
	case "!=":
		return actual != v
	case ">":
		return actual > v
	case ">=":
		return actual >= v
	case "<":
		return actual < v
	case "<=":
		return actual <= v
	default:
		return false
	}
}

func matchBool(actual bool, op, target string) bool {
	want := target == "1" || strings.EqualFold(target, "true")
	if op == "!=" {
		return actual != want
	}
	return actual == want
}

func matchFloat(actual float64, op, target string) bool {
	s := strings.TrimSpace(target)
	if len(s) > 1 && (s[len(s)-1] == 's' || s[len(s)-1] == 'S') {
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return false
	}
	const eps = 1e-9
	switch op {
	case "==":
		diff := actual - v
		if diff < 0 {
			diff = -diff
		}
		return diff <= eps
	case "!=":
		diff := actual - v
		if diff < 0 {
			diff = -diff
		}
		return diff > eps
	case ">":
		return actual > v
	case ">=":
		return actual >= v-eps
	case "<":
		return actual < v
	case "<=":
		return actual <= v+eps
	default:
		return false
	}
}
