package ipdatum

import (
	"errors"
	"fmt"
)

// APIError is returned when the IPDatum API returns a non-2xx HTTP status or invalid payload.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter *int
	Body       string
}

func (e *APIError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("ipdatum: HTTP %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("ipdatum: %s (%s)", e.Message, e.Code)
}

// IsRateLimited reports whether err wraps an IPDatum HTTP 429 rate-limit response.
func IsRateLimited(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == 429
}
