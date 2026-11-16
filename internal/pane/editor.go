package pane

import "unicode/utf8"

type event int

const (
	evNone event = iota
	evSubmit
	evCancel
	evPendingEsc // a lone ESC so far: cancel unless an escape sequence follows
)

// editor is a raw-mode line editor. It ignores terminal escape sequences
// (arrows, bracketed-paste markers) so they never end up inside a secret.
type editor struct {
	buf []byte
	esc int // 0 none, 1 after ESC, 2 inside CSI, 3 after SS3
	max int
}

func (e *editor) feed(chunk []byte) event {
	for _, b := range chunk {
		switch e.esc {
		case 1:
			switch b {
			case '[':
				e.esc = 2
			case 'O':
				e.esc = 3
			default:
				e.esc = 0 // Alt+key: dropped
			}
			continue
		case 2:
			if b >= 0x40 && b <= 0x7e {
				e.esc = 0
			}
			continue
		case 3:
			e.esc = 0
			continue
		}
		switch {
		case b == 0x1b:
			e.esc = 1
		case b == '\r' || b == '\n':
			return evSubmit
		case b == 0x03:
			return evCancel
		case b == 0x04 && len(e.buf) == 0:
			return evCancel
		case b == 0x7f || b == 0x08:
			if len(e.buf) > 0 {
				_, size := utf8.DecodeLastRune(e.buf)
				e.buf = e.buf[:len(e.buf)-size]
			}
		case b == 0x15: // Ctrl+U
			e.buf = e.buf[:0]
		case b < 0x20:
			// other control bytes (Tab included) are not part of a secret
		default:
			if e.max == 0 || len(e.buf) < e.max {
				e.buf = append(e.buf, b)
			}
		}
	}
	if e.esc == 1 {
		return evPendingEsc
	}
	return evNone
}

func (e *editor) text() string { return string(e.buf) }

func (e *editor) wipe() {
	for i := range e.buf {
		e.buf[i] = 0
	}
	e.buf = e.buf[:0]
}
