package admission

func readStableMountTable[T any](read func() (T, error), equal func(T, T) bool, changed error) (T, error) {
	var zero T
	previous, err := read()
	if err != nil {
		return zero, err
	}
	for attempt := 1; attempt < 5; attempt++ {
		current, err := read()
		if err != nil {
			return zero, err
		}
		if equal(previous, current) {
			return current, nil
		}
		previous = current
	}
	return zero, changed
}
