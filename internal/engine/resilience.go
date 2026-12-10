package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"crossverify/internal/types"
)

const (
	CircuitClosed   = "CLOSED"
	CircuitOpen     = "OPEN"
	CircuitHalfOpen = "HALF_OPEN"

	defaultCircuitFailureThreshold = 5
	defaultCircuitCooldown         = 30 * time.Second
	minRetryAfter                  = 1 * time.Second
	maxRetryAfter                  = 60 * time.Second
)

var ErrCircuitOpen = errors.New("provider circuit breaker is open")

// sharedLedgerAdmissionMu serializes multi-ledger reserve+rollback critical sections
// in-process so a doomed admission that rolls back an earlier shared ledger cannot
// expose transient headroom depletion to a concurrent admissible request. It is never
// held across provider HTTP I/O, settlement, re-estimation, or retry backoff.
var sharedLedgerAdmissionMu sync.Mutex

// CircuitBreaker tracks consecutive infrastructure failures per provider and transitions
// cleanly between CLOSED, OPEN, and HALF_OPEN states.
type CircuitBreaker struct {
	mu               sync.Mutex
	state            string
	failures         int
	failureThreshold int
	cooldown         time.Duration
	openedAt         time.Time
	halfOpenInFlight bool
	nowFn            func() time.Time
}

func NewCircuitBreaker(failureThreshold int, cooldown time.Duration, nowFn func() time.Time) *CircuitBreaker {
	if failureThreshold <= 0 {
		failureThreshold = defaultCircuitFailureThreshold
	}
	if cooldown <= 0 {
		cooldown = defaultCircuitCooldown
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &CircuitBreaker{
		state:            CircuitClosed,
		failureThreshold: failureThreshold,
		cooldown:         cooldown,
		nowFn:            nowFn,
	}
}

func (cb *CircuitBreaker) State() string {
	if cb == nil {
		return CircuitClosed
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state == CircuitOpen && !cb.nowFn().Before(cb.openedAt.Add(cb.cooldown)) {
		return CircuitHalfOpen
	}
	return cb.state
}

func (cb *CircuitBreaker) Allow() error {
	if cb == nil {
		return nil
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFn()
	switch cb.state {
	case CircuitClosed:
		return nil
	case CircuitOpen:
		if now.Before(cb.openedAt.Add(cb.cooldown)) {
			return fmt.Errorf("%w: retry after %s", ErrCircuitOpen, cb.openedAt.Add(cb.cooldown).Sub(now).Round(time.Millisecond))
		}
		cb.state = CircuitHalfOpen
		cb.halfOpenInFlight = true
		return nil
	case CircuitHalfOpen:
		if cb.halfOpenInFlight {
			return fmt.Errorf("%w: half-open probe already in flight", ErrCircuitOpen)
		}
		cb.halfOpenInFlight = true
		return nil
	default:
		cb.state = CircuitClosed
		return nil
	}
}

func (cb *CircuitBreaker) CancelProbe() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.halfOpenInFlight = false
}

func (cb *CircuitBreaker) RecordSuccess() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.state = CircuitClosed
	cb.failures = 0
	cb.halfOpenInFlight = false
}

func (cb *CircuitBreaker) RecordFailure() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.halfOpenInFlight = false
	if cb.state == CircuitHalfOpen {
		cb.state = CircuitOpen
		cb.openedAt = cb.nowFn()
		cb.failures = cb.failureThreshold
		return
	}
	cb.failures++
	if cb.failures >= cb.failureThreshold {
		cb.state = CircuitOpen
		cb.openedAt = cb.nowFn()
	}
}

// ParseRetryAfter parses an HTTP Retry-After header (integer seconds or HTTP-date),
// clamping the resulting delay to [1s, 60s].
func ParseRetryAfter(headerVal string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return 0, false
	}
	var d time.Duration
	if secs, err := strconv.Atoi(trimmed); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(trimmed); err == nil {
		d = t.Sub(now)
	} else {
		return 0, false
	}
	if d < minRetryAfter {
		d = minRetryAfter
	}
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	return d, true
}

// FullJitterBackoff computes AWS-style full jitter backoff in [0, min(maxDelay, base * 2^attempt)].
func FullJitterBackoff(attempt int, base, maxDelay time.Duration, randFloat func() float64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if base <= 0 {
		base = time.Second
	}
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second
	}
	if maxDelay < base {
		maxDelay = base
	}
	capDelay := maxDelay
	if attempt < 30 {
		mult := float64(base) * math.Pow(2, float64(attempt))
		if mult < float64(maxDelay) {
			capDelay = time.Duration(mult)
		}
	}
	f := 0.0
	if randFloat != nil {
		f = randFloat()
	} else {
		f = rand.Float64()
	}
	if math.IsNaN(f) || f < 0 {
		f = 0
	}
	if f > 1 {
		f = 1
	}
	return time.Duration(f * float64(capDelay))
}

// RetryOptions configures per-send CostLedger accounting, circuit-breaker protection,
// and bounded retries around a single ProviderAdapter.Chat operation.
type RetryOptions struct {
	Provider              string
	Model                 string
	AuditID               string
	AttemptID             string
	ReviewerAlias         string
	Phase                 string
	Breaker               *CircuitBreaker
	Ledger                *CostLedger
	SecondaryLedger       *CostLedger
	AdditionalCostLedgers []*CostLedger
	Bound                 BillableUpperBound
	Pricing               types.ModelPricing
	BudgetEnforced        bool
	ReestimateOnCeiling   func() (BillableUpperBound, types.ModelPricing, error)
	MaxRetries            int
	BaseDelay             time.Duration
	MaxDelay              time.Duration
	RandFloat             func() float64
	NowFn                 func() time.Time
}

func isTransientHTTPRetryError(parentCtx context.Context, err error) bool {
	if err == nil || parentCtx.Err() != nil {
		return false
	}
	if errors.Is(err, ErrEgressPolicyDenied) || errors.Is(err, ErrRedirectBlocked) || errors.Is(err, ErrCircuitOpen) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "client.timeout") ||
		strings.Contains(msg, "timeout awaiting response headers") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof")
}

func isTransientHTTPStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusInternalServerError ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func isPreSendLocalError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrEgressPolicyDenied) || errors.Is(err, ErrCircuitOpen) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var pe *ProviderError
	if errors.As(err, &pe) && pe.Code == "request_build_error" {
		return true
	}
	return false
}

func isInfraFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrEgressPolicyDenied) || errors.Is(err, ErrCostBudgetExceeded) ||
		errors.Is(err, ErrBudgetCeilingActivated) || errors.Is(err, ErrProviderBillingBoundViolated) ||
		errors.Is(err, ErrUnboundedGatewayBilling) || errors.Is(err, ErrUnknownModelPricing) ||
		errors.Is(err, ErrUnboundedBillableRequest) {
		return false
	}
	var pe *ProviderError
	if errors.As(err, &pe) && pe.HTTPStatus > 0 {
		return pe.HTTPStatus == http.StatusTooManyRequests || pe.HTTPStatus >= 500
	}
	return true
}

func isRetryableSendError(parentCtx context.Context, err error) bool {
	if err == nil || parentCtx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrEgressPolicyDenied) ||
		errors.Is(err, ErrRedirectBlocked) ||
		errors.Is(err, ErrCostBudgetExceeded) ||
		errors.Is(err, ErrBudgetCeilingActivated) ||
		errors.Is(err, ErrProviderBillingBoundViolated) ||
		errors.Is(err, ErrUnboundedGatewayBilling) ||
		errors.Is(err, ErrUnknownModelPricing) ||
		errors.Is(err, ErrUnboundedBillableRequest) ||
		errors.Is(err, ErrCircuitOpen) {
		return false
	}
	var pe *ProviderError
	if errors.As(err, &pe) {
		if pe.HTTPStatus > 0 {
			return pe.Retryable || isTransientHTTPStatus(pe.HTTPStatus)
		}
		if pe.Retryable {
			return true
		}
	}
	return isTransientHTTPRetryError(parentCtx, err)
}

// IsFailoverEligible reports whether err qualifies for failing over to a backup model/provider.
func IsFailoverEligible(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrEgressPolicyDenied) ||
		errors.Is(err, ErrRedirectBlocked) ||
		errors.Is(err, ErrCostBudgetExceeded) ||
		errors.Is(err, ErrBudgetCeilingActivated) ||
		errors.Is(err, ErrProviderBillingBoundViolated) ||
		errors.Is(err, ErrUnboundedGatewayBilling) ||
		errors.Is(err, ErrUnknownModelPricing) ||
		errors.Is(err, ErrUnboundedBillableRequest) {
		return false
	}
	if errors.Is(err, ErrCircuitOpen) {
		return true
	}
	var pe *ProviderError
	if errors.As(err, &pe) {
		if pe.HTTPStatus > 0 {
			return pe.HTTPStatus == http.StatusTooManyRequests ||
				pe.HTTPStatus == http.StatusForbidden ||
				pe.HTTPStatus >= 500
		}
		if pe.FailoverEligible {
			return true
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "client.timeout") ||
		strings.Contains(msg, "timeout awaiting response headers") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof")
}

// DoWithRetryAndBreaker executes sendFn with CircuitBreaker gating, per-send CostLedger
// reservation/settlement/uncertain-retention/release, and bounded retries with Retry-After + jitter.
func DoWithRetryAndBreaker(
	ctx context.Context,
	opts RetryOptions,
	sendFn func(context.Context) (ProviderChatResponse, error),
) (ProviderChatResponse, error) {
	retries := opts.MaxRetries
	if retries < 0 {
		retries = 0
	}
	baseDelay := opts.BaseDelay
	if baseDelay <= 0 {
		baseDelay = 2 * time.Second
	}
	maxDelay := opts.MaxDelay
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return ProviderChatResponse{}, err
		}
		if opts.Breaker != nil {
			if err := opts.Breaker.Allow(); err != nil {
				return ProviderChatResponse{}, err
			}
		}

		activeLedgers := OrderCostLedgersByScope(DeduplicateCostLedgers(opts.Ledger, opts.SecondaryLedger, opts.AdditionalCostLedgers))
		releaseLedgers := func(resIDs []string) {
			for i := len(activeLedgers) - 1; i >= 0; i-- {
				if i < len(resIDs) && resIDs[i] != "" {
					activeLedgers[i].Release(resIDs[i])
				}
			}
		}
		markLedgersUncertain := func(resIDs []string) {
			for i, l := range activeLedgers {
				if i < len(resIDs) && resIDs[i] != "" {
					l.MarkUncertain(resIDs[i])
				}
			}
		}

		resIDs, rollbackFailed, rerr := reserveAllLedgers(activeLedgers, opts)
		if !rollbackFailed && errors.Is(rerr, ErrBudgetCeilingActivated) {
			if opts.ReestimateOnCeiling == nil {
				if opts.Breaker != nil {
					opts.Breaker.CancelProbe()
				}
				return ProviderChatResponse{}, rerr
			}
			newBound, newPricing, reErr := opts.ReestimateOnCeiling()
			if reErr != nil {
				if opts.Breaker != nil {
					opts.Breaker.CancelProbe()
				}
				return ProviderChatResponse{}, reErr
			}
			opts.Bound = newBound
			opts.Pricing = newPricing
			opts.BudgetEnforced = true
			resIDs, _, rerr = reserveAllLedgers(activeLedgers, opts)
		}
		if rerr != nil {
			if opts.Breaker != nil {
				opts.Breaker.CancelProbe()
			}
			return ProviderChatResponse{}, rerr
		}

		if err := ctx.Err(); err != nil {
			releaseLedgers(resIDs)
			if opts.Breaker != nil {
				opts.Breaker.CancelProbe()
			}
			return ProviderChatResponse{}, err
		}

		resp, sendErr := sendFn(ctx)
		if sendErr == nil {
			if opts.Breaker != nil {
				opts.Breaker.RecordSuccess()
			}
			if len(activeLedgers) > 0 {
				settlePricing := opts.Pricing
				if opts.Bound.Pricing.IsConfigured() {
					settlePricing = opts.Bound.Pricing
				}
				anyBudgetActive := opts.BudgetEnforced || AnyLedgerHasBudget(activeLedgers)
				if !resp.Usage.UsageComplete && settlePricing.IsConfigured() && anyBudgetActive {
					markLedgersUncertain(resIDs)
				} else {
					settleErrs := make([]error, 0, len(activeLedgers))
					for i, l := range activeLedgers {
						var resID string
						if i < len(resIDs) {
							resID = resIDs[i]
						}
						if sErr := l.Settle(resID, resp.Usage, settlePricing); sErr != nil {
							settleErrs = append(settleErrs, sErr)
						}
					}
					if err := joinAllSettlementErrors(settleErrs); err != nil {
						return ProviderChatResponse{}, err
					}
				}
			}
			return resp, nil
		}

		lastErr = sendErr
		if len(activeLedgers) > 0 {
			if isPreSendLocalError(sendErr) {
				releaseLedgers(resIDs)
			} else {
				markLedgersUncertain(resIDs)
			}
		}

		if opts.Breaker != nil {
			if errors.Is(sendErr, context.Canceled) && ctx.Err() == context.Canceled {
				opts.Breaker.CancelProbe()
			} else if isInfraFailure(sendErr) {
				opts.Breaker.RecordFailure()
			} else {
				opts.Breaker.RecordSuccess()
			}
		}

		if attempt >= retries || !isRetryableSendError(ctx, sendErr) {
			return ProviderChatResponse{}, lastErr
		}

		delay := FullJitterBackoff(attempt, baseDelay, maxDelay, opts.RandFloat)
		var pe *ProviderError
		if errors.As(sendErr, &pe) && pe.RetryAfter > 0 {
			jitterFrac := 0.0
			if opts.RandFloat != nil {
				jitterFrac = opts.RandFloat()
			} else {
				jitterFrac = rand.Float64()
			}
			if math.IsNaN(jitterFrac) || jitterFrac < 0 {
				jitterFrac = 0
			}
			if jitterFrac > 1 {
				jitterFrac = 1
			}
			extraCap := pe.RetryAfter / 10
			if extraCap > 500*time.Millisecond {
				extraCap = 500 * time.Millisecond
			}
			delay = pe.RetryAfter + time.Duration(jitterFrac*float64(extraCap))
			if delay > maxRetryAfter {
				delay = maxRetryAfter
			}
		}

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ProviderChatResponse{}, ctx.Err()
		}
	}
	return ProviderChatResponse{}, lastErr
}

func reserveAllLedgers(activeLedgers []*CostLedger, opts RetryOptions) ([]string, bool, error) {
	if len(activeLedgers) == 0 {
		return nil, false, nil
	}
	if len(activeLedgers) > 1 {
		sharedLedgerAdmissionMu.Lock()
		defer sharedLedgerAdmissionMu.Unlock()
	}
	resIDs := make([]string, len(activeLedgers))
	for i, l := range activeLedgers {
		resID, err := l.Reserve(opts.AuditID, opts.AttemptID, opts.ReviewerAlias, opts.Provider, opts.Model, opts.Phase, opts.Bound)
		if err != nil {
			var rollbackErrs []error
			for j := i - 1; j >= 0; j-- {
				if resIDs[j] == "" {
					continue
				}
				if relErr := activeLedgers[j].ReleaseWithError(resIDs[j]); relErr != nil {
					if activeLedgers[j] == opts.Ledger {
						rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback primary ledger reservation %s: %w", resIDs[j], relErr))
					} else {
						rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback ledger[%d] reservation %s: %w", j, resIDs[j], relErr))
					}
				}
			}
			if len(rollbackErrs) > 0 {
				return nil, true, errors.Join(append([]error{err}, rollbackErrs...)...)
			}
			return nil, false, err
		}
		resIDs[i] = resID
	}
	return resIDs, false, nil
}

func joinAllSettlementErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	boundErrs := make([]error, 0, len(errs))
	otherErrs := make([]error, 0, len(errs))
	for _, err := range errs {
		if err == nil {
			continue
		}
		if errors.Is(err, ErrProviderBillingBoundViolated) {
			boundErrs = append(boundErrs, err)
		} else {
			otherErrs = append(otherErrs, err)
		}
	}
	ordered := make([]error, 0, len(boundErrs)+len(otherErrs))
	ordered = append(ordered, boundErrs...)
	ordered = append(ordered, otherErrs...)
	switch len(ordered) {
	case 0:
		return nil
	case 1:
		return ordered[0]
	default:
		return errors.Join(ordered...)
	}
}
