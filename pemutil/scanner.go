package pemutil

import (
	"bufio"
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"iter"
)

// Scanner yields decoded PEM blocks from r without buffering the entire stream upfront.
func Scanner(r io.Reader) iter.Seq2[*pem.Block, error] {
	return func(yield func(*pem.Block, error) bool) {
		s := bufio.NewScanner(r)

		s.Split(func(data []byte, eof bool) (advance int, token []byte, err error) {
			start := bytes.Index(data, []byte("-----BEGIN "))
			if start == -1 {
				if eof {
					return len(data), nil, nil
				}
				if len(data) > 11 {
					return len(data) - 11, nil, nil
				}
				return 0, nil, nil
			}

			end := bytes.Index(data[start:], []byte("-----END "))
			if end == -1 {
				if eof {
					return len(data), nil, errors.New("unclosed PEM block")
				}
				return start, nil, nil
			}

			pos := start + end + 9
			idx := bytes.Index(data[pos:], []byte("-----"))
			if idx == -1 {
				if eof {
					return len(data), nil, errors.New("malformed PEM END line")
				}
				return start, nil, nil
			}

			pos += idx + 5
			return pos, data[start:pos], nil
		})

		for s.Scan() {
			block, _ := pem.Decode(s.Bytes())
			if block == nil {
				continue
			}
			if !yield(block, nil) {
				return
			}
		}

		if err := s.Err(); err != nil {
			yield(nil, err)
		}
	}
}
