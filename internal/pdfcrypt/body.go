package pdfcrypt

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/digitorus/pdf"
)

// EncryptBody encrypts the strings and stream data of object n's body (the
// text between "obj" and "endobj", as pdfwrite writes it), writing each
// string in hex and the stream's /Length anew. The body's stream must have
// a direct /Length. The data of an XMP metadata stream stays plain when
// the document does not encrypt its metadata; cross-reference streams and
// signature dictionaries are refused (their content stays plain, which
// pdfwrite's callers never ask of an encrypted document).
func (h *Handler) EncryptBody(body string, n, gen int) (string, error) {
	var out strings.Builder
	out.Grow(len(body) + len(body)/4)
	depth := 0
	prev := ""              // the previous token
	lenAt, lenTok := -1, "" // where the stream's /Length value is in out
	lenIndirect := false
	typ := ""
	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case c == '(':
			s, j, err := literal(body, i)
			if err != nil {
				return "", err
			}
			out.WriteString(hexString(h.Encrypt(n, gen, s)))
			i, prev = j, "()"
		case c == '<' && i+1 < len(body) && body[i+1] == '<':
			depth++
			out.WriteString("<<")
			i, prev = i+2, "<<"
		case c == '>' && i+1 < len(body) && body[i+1] == '>':
			depth--
			out.WriteString(">>")
			i, prev = i+2, ">>"
		case c == '<':
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return "", errors.New("unterminated hex string")
			}
			s, err := hexDecode(body[i+1 : i+end])
			if err != nil {
				return "", err
			}
			out.WriteString(hexString(h.Encrypt(n, gen, s)))
			i, prev = i+end+1, "<>"
		case c == '%':
			end := strings.IndexAny(body[i:], "\r\n")
			if end < 0 {
				end = len(body) - i
			}
			out.WriteString(body[i : i+end])
			i += end
		case isSpace(c) || c == '[' || c == ']' || c == '{' || c == '}':
			out.WriteByte(c)
			i++
		default:
			j := i + 1
			for j < len(body) && !isSpace(body[j]) && !isDelim(body[j]) {
				j++
			}
			tok := body[i:j]
			if c == '/' {
				if prev == "/Type" {
					typ = tok[1:]
				}
			} else if tok == "stream" && depth == 0 {
				return h.stream(out.String(), body[j:], n, gen, lenAt, lenTok, lenIndirect, typ)
			} else if prev == "/Length" && depth == 1 && isInt(tok) {
				lenAt, lenTok, lenIndirect = out.Len(), tok, false
			} else if lenAt >= 0 && prev == lenTok && isInt(tok) && strings.TrimSpace(out.String()[lenAt+len(lenTok):]) == "" {
				lenIndirect = true // "/Length 12 0 R"
			}
			if c == '/' && (tok == "/Sig" || tok == "/DocTimeStamp") && prev == "/Type" {
				return "", errors.New("signature dictionaries cannot be encrypted")
			}
			if c == '/' && tok == "/XRef" && prev == "/Type" {
				return "", errors.New("cross-reference streams are not encrypted")
			}
			out.WriteString(tok)
			i, prev = j, tok
		}
	}
	return out.String(), nil
}

// stream finishes EncryptBody at a stream: head is the dictionary as
// written, rest what follows "stream".
func (h *Handler) stream(head, rest string, n, gen, lenAt int, lenTok string, indirect bool, typ string) (string, error) {
	if lenAt < 0 || indirect {
		return "", errors.New("a stream to encrypt needs a direct /Length")
	}
	rest = strings.TrimPrefix(rest, "\r")
	rest = strings.TrimPrefix(rest, "\n")
	// The data is /Length bytes: any byte of it may be a \r or \n, so
	// none is trimmed from it.
	length, _ := strconv.Atoi(lenTok)
	if length < 0 || length > len(rest) || !strings.HasPrefix(strings.TrimLeft(rest[length:], "\r\n \t"), "endstream") {
		return "", errors.New("a stream's /Length does not match its data")
	}
	enc := []byte(rest[:length])
	if typ != "Metadata" || h.encryptMetadata {
		enc = h.Encrypt(n, gen, enc)
	}
	var b strings.Builder
	b.Grow(len(head) + len(enc) + 32)
	b.WriteString(head[:lenAt])
	b.WriteString(strconv.Itoa(len(enc)))
	b.WriteString(head[lenAt+len(lenTok):])
	b.WriteString("stream\n")
	b.Write(enc)
	b.WriteString("\nendstream")
	return b.String(), nil
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	return strings.IndexByte("()<>[]{}/%", c) >= 0
}

func isInt(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// literal decodes the literal string starting at body[i] ('('), returning
// its bytes and the index after it.
func literal(body string, i int) ([]byte, int, error) {
	var b []byte
	depth := 0
	for j := i; j < len(body); j++ {
		c := body[j]
		switch {
		case c == '(':
			if depth > 0 {
				b = append(b, c)
			}
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return b, j + 1, nil
			}
			b = append(b, c)
		case c == '\\' && j+1 < len(body):
			j++
			switch e := body[j]; e {
			case 'n':
				b = append(b, '\n')
			case 'r':
				b = append(b, '\r')
			case 't':
				b = append(b, '\t')
			case 'b':
				b = append(b, '\b')
			case 'f':
				b = append(b, '\f')
			case '\r':
				if j+1 < len(body) && body[j+1] == '\n' {
					j++
				}
			case '\n':
			default:
				if e >= '0' && e <= '7' {
					v, k := 0, 0
					for ; k < 3 && j+k < len(body) && body[j+k] >= '0' && body[j+k] <= '7'; k++ {
						v = v*8 + int(body[j+k]-'0')
					}
					b = append(b, byte(v))
					j += k - 1
				} else {
					b = append(b, e)
				}
			}
		default:
			b = append(b, c)
		}
	}
	return nil, 0, errors.New("unterminated string")
}

// hexDecode decodes a hex string's content (spaces allowed, an odd last
// digit followed by 0).
func hexDecode(s string) ([]byte, error) {
	clean := make([]byte, 0, len(s)+1)
	for i := 0; i < len(s); i++ {
		if !isSpace(s[i]) {
			clean = append(clean, s[i])
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	out := make([]byte, len(clean)/2)
	if _, err := hex.Decode(out, clean); err != nil {
		return nil, fmt.Errorf("bad hex string: %w", err)
	}
	return out, nil
}

func hexString(b []byte) string { return "<" + hex.EncodeToString(b) + ">" }

// serialize writes a direct value as PDF (the /Encrypt dictionary, to
// write it again as stored); depth bounds nesting.
func serialize(v pdf.Value, depth int) string {
	if depth > 8 {
		return "null"
	}
	switch v.Kind() {
	case pdf.Bool:
		return strconv.FormatBool(v.Bool())
	case pdf.Integer:
		return strconv.FormatInt(v.Int64(), 10)
	case pdf.Real:
		return strconv.FormatFloat(v.Float64(), 'f', -1, 64)
	case pdf.String:
		return hexString([]byte(v.RawString()))
	case pdf.Name:
		return name(v.Name())
	case pdf.Array:
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = serialize(v.Index(i), depth+1)
		}
		return "[" + strings.Join(parts, " ") + "]"
	case pdf.Dict:
		var b strings.Builder
		b.WriteString("<<")
		for _, k := range v.Keys() {
			b.WriteString(" " + name(k) + " " + serialize(v.Key(k), depth+1))
		}
		b.WriteString(" >>")
		return b.String()
	}
	return "null"
}

// name writes a PDF name, escaping what is not a regular character.
func name(s string) string {
	var b strings.Builder
	b.WriteByte('/')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '#' || isDelim(c) {
			fmt.Fprintf(&b, "#%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
