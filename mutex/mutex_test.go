package mutex

import (
	"errors"
	"sync"
	"testing"
)

type rwItem struct {
	RWLock
	val     int
	version int
	events  []string
}

func (i *rwItem) Defer() {
	i.version++
	i.events = append(i.events, "defer")
}

type basicItem struct {
	Lock
	val int
}

func TestRWLock_ReadWriteAndDeferOrder(t *testing.T) {
	item := &rwItem{val: 10}

	got := Write(item, func(i *rwItem) int {
		i.val += 5
		i.events = append(i.events, "write")
		return i.val
	})
	if got != 15 {
		t.Fatalf("expected 15, got %d", got)
	}
	if item.version != 1 {
		t.Fatalf("expected version 1, got %d", item.version)
	}
	if len(item.events) != 2 || item.events[0] != "write" || item.events[1] != "defer" {
		t.Fatalf("expected [write defer], got %v", item.events)
	}

	readVal := Read(item, func(i *rwItem) int {
		return i.val
	})
	if readVal != 15 || item.version != 1 {
		t.Fatalf("unexpected read result (%d) or version (%d)", readVal, item.version)
	}
}

func TestReadErr_AndWriteErr(t *testing.T) {
	item := &rwItem{val: 42}
	errBoom := errors.New("boom")

	if _, err := ReadErr(item, func(i *rwItem) (int, error) {
		return 0, errBoom
	}); !errors.Is(err, errBoom) {
		t.Fatalf("expected errBoom, got %v", err)
	}

	val, err := WriteErr(item, func(i *rwItem) (int, error) {
		i.val = 99
		return i.val, nil
	})
	if err != nil || val != 99 || item.version != 1 {
		t.Fatalf("expected (99, nil, version=1), got (%d, %v, version=%d)", val, err, item.version)
	}
}

func TestBasicLock_Concurrent(t *testing.T) {
	item := &basicItem{}

	var wg sync.WaitGroup
	for range 25 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 100 {
				Exec(item, func(i *basicItem) {
					i.val++
				})
			}
		}()
		go func() {
			defer wg.Done()
			for range 100 {
				_ = Read(item, func(i *basicItem) int {
					return i.val
				})
			}
		}()
	}
	wg.Wait()

	if item.val != 2500 {
		t.Fatalf("expected 2500, got %d", item.val)
	}
}
