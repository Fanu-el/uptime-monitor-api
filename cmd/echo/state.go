package main

func transition(status string, failures int, success bool, failureThreshold int) (string, int) {
	if success {
		return "up", 0
	}
	failures++
	if failures >= failureThreshold {
		return "down", failures
	}
	return status, failures
}
