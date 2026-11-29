// Package transport frames MCP stdio messages. Proxy mode writes these frames
// to stdout and nothing else. Diagnostics stay on stderr.
package transport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// MaxFrame is the largest single message accepted on stdio.
const MaxFrame = 16 << 20

// ErrEmpty is a blank line. Callers skip it.
var ErrEmpty = errors.New("empty frame")

// ReadFrame reads one newline-delimited JSON message.
func ReadFrame(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 {
			if buf.Len()+len(chunk) > MaxFrame {
				return nil, fmt.Errorf("frame exceeds %d bytes", MaxFrame)
			}
			buf.Write(chunk)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				break
			}
			return nil, err
		}
		break
	}
	line := bytes.TrimRight(buf.Bytes(), "\r\n")
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, ErrEmpty
	}
	if bytes.Contains(line, []byte{'\n'}) {
		return nil, fmt.Errorf("frame contains a newline")
	}
	return line, nil
}

// WriteFrame writes one compact JSON message and a newline.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("empty frame")
	}
	if bytes.Contains(payload, []byte{'\n'}) || bytes.Contains(payload, []byte{'\r'}) {
		return fmt.Errorf("refusing to write a frame that contains a newline")
	}
	var buf bytes.Buffer
	buf.Grow(len(payload) + 1)
	buf.Write(payload)
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}
