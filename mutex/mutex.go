package mutex

import "sync"

type Lockable interface {
	Locker(read bool) sync.Locker
}

type Deferrer interface {
	Defer()
}

type RWLock struct {
	mu sync.RWMutex
}

func (l *RWLock) Locker(read bool) sync.Locker {
	if read {
		return l.mu.RLocker()
	}
	return &l.mu
}

type Lock struct {
	mu sync.Mutex
}

func (l *Lock) Locker(_ bool) sync.Locker {
	return &l.mu
}

func lock(target Lockable, read bool) sync.Locker {
	locker := target.Locker(read)
	locker.Lock()
	return locker
}

func Read[T Lockable, R any](target T, fn func(T) R) R {
	defer lock(target, true).Unlock()
	return fn(target)
}

func ReadErr[T Lockable, R any](target T, fn func(T) (R, error)) (R, error) {
	defer lock(target, true).Unlock()
	return fn(target)
}

func Write[T Lockable, R any](target T, fn func(T) R) R {
	defer lock(target, false).Unlock()

	if d, ok := any(target).(Deferrer); ok {
		defer d.Defer()
	}

	return fn(target)
}

func WriteErr[T Lockable, R any](target T, fn func(T) (R, error)) (R, error) {
	defer lock(target, false).Unlock()

	if d, ok := any(target).(Deferrer); ok {
		defer d.Defer()
	}

	return fn(target)
}

func Exec[T Lockable](target T, fn func(T)) {
	Write(target, func(t T) struct{} {
		fn(t)
		return struct{}{}
	})
}
