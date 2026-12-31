package pemutil

import (
	"bytes"
	"encoding/gob"
	"encoding/pem"
	"fmt"
	"io"
)

// EncodeGobBlock gob-encodes meta and writes it as a PEM block of blockType.
func EncodeGobBlock[T any](w io.Writer, blockType string, meta *T) error {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(meta); err != nil {
		return fmt.Errorf("gob encode %s: %w", blockType, err)
	}
	if err := pem.Encode(w, &pem.Block{Type: blockType, Bytes: buf.Bytes()}); err != nil {
		return fmt.Errorf("encode %s PEM block: %w", blockType, err)
	}
	return nil
}

// DecodeGobBlock decodes a gob-encoded PEM block payload into a new *T.
func DecodeGobBlock[T any](block *pem.Block) (*T, error) {
	var out T
	if err := gob.NewDecoder(bytes.NewReader(block.Bytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("gob decode %s: %w", block.Type, err)
	}
	return &out, nil
}
