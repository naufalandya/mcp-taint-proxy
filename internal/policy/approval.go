package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

var (
	ErrTicketNotFound        = errors.New("approval ticket not found")
	ErrTicketNotPending      = errors.New("approval ticket is not pending")
	ErrTicketExpired         = errors.New("approval ticket expired")
	ErrTicketAlreadyUsed     = errors.New("approval ticket already consumed (replay rejected)")
	ErrTicketNotApproved     = errors.New("approval ticket has not been approved")
	ErrTicketContextMismatch = errors.New("approval ticket does not match session, tool, or arguments")
)

// ApprovalStore manages single-use human-in-the-loop approval tickets.
type ApprovalStore struct {
	mu      sync.Mutex
	tickets map[string]*domain.ApprovalTicket
	ttl     time.Duration
	nowFunc func() time.Time
}

// NewApprovalStore creates an ApprovalStore with the given TTL (defaults to 5 minutes if <= 0).
func NewApprovalStore(ttl time.Duration) *ApprovalStore {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &ApprovalStore{
		tickets: make(map[string]*domain.ApprovalTicket),
		ttl:     ttl,
		nowFunc: time.Now,
	}
}

// CreateOrGetPending returns an existing non-expired pending ticket for the exact
// (sessionID, toolName, argsHash) tuple, or creates a new one.
func (s *ApprovalStore) CreateOrGetPending(sessionID, toolName, argsHash, ruleID, reason string) domain.ApprovalTicket {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFunc().UTC()

	for _, t := range s.tickets {
		if t.Status == domain.ApprovalPending &&
			t.SessionID == sessionID &&
			t.ToolName == toolName &&
			t.ArgsHash == argsHash {
			if now.Before(t.ExpiresAt) {
				return *t
			}
			t.Status = domain.ApprovalExpired
		}
	}

	id := newTicketID()
	ticket := &domain.ApprovalTicket{
		ID:        id,
		SessionID: sessionID,
		ToolName:  toolName,
		ArgsHash:  argsHash,
		RuleID:    ruleID,
		Reason:    reason,
		Status:    domain.ApprovalPending,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	s.tickets[id] = ticket
	return *ticket
}

// Approve transitions a pending, non-expired ticket to approved.
func (s *ApprovalStore) Approve(id, approver string) (domain.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return domain.ApprovalTicket{}, ErrTicketNotFound
	}
	now := s.nowFunc().UTC()
	if now.After(t.ExpiresAt) {
		t.Status = domain.ApprovalExpired
		return *t, ErrTicketExpired
	}
	if t.Status != domain.ApprovalPending {
		return *t, fmt.Errorf("%w: status=%s", ErrTicketNotPending, t.Status)
	}
	if strings.TrimSpace(approver) == "" {
		approver = "operator"
	}
	t.Status = domain.ApprovalApproved
	t.ApprovedBy = approver
	t.DecidedAt = &now
	return *t, nil
}

// Deny transitions a pending ticket to denied.
func (s *ApprovalStore) Deny(id, approver string) (domain.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return domain.ApprovalTicket{}, ErrTicketNotFound
	}
	if t.Status != domain.ApprovalPending {
		return *t, fmt.Errorf("%w: status=%s", ErrTicketNotPending, t.Status)
	}
	now := s.nowFunc().UTC()
	if strings.TrimSpace(approver) == "" {
		approver = "operator"
	}
	t.Status = domain.ApprovalDenied
	t.ApprovedBy = approver
	t.DecidedAt = &now
	return *t, nil
}

// Consume validates an approved ticket against session, tool, and canonical argument hash,
// atomically marking it consumed so it cannot be replayed.
func (s *ApprovalStore) Consume(id, sessionID, toolName, argsHash string) (domain.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return domain.ApprovalTicket{}, ErrTicketNotFound
	}
	now := s.nowFunc().UTC()
	if t.Status == domain.ApprovalConsumed {
		return *t, ErrTicketAlreadyUsed
	}
	if now.After(t.ExpiresAt) {
		t.Status = domain.ApprovalExpired
		return *t, ErrTicketExpired
	}
	if t.Status != domain.ApprovalApproved {
		return *t, fmt.Errorf("%w: status=%s", ErrTicketNotApproved, t.Status)
	}
	if t.SessionID != sessionID || t.ToolName != toolName || t.ArgsHash != argsHash {
		return *t, ErrTicketContextMismatch
	}
	t.Status = domain.ApprovalConsumed
	return *t, nil
}

// Get returns a copy of a ticket by ID.
func (s *ApprovalStore) Get(id string) (domain.ApprovalTicket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return domain.ApprovalTicket{}, false
	}
	return *t, true
}

// List returns all tickets sorted newest-first.
func (s *ApprovalStore) List() []domain.ApprovalTicket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.ApprovalTicket, 0, len(s.tickets))
	for _, t := range s.tickets {
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b domain.ApprovalTicket) int {
		if b.CreatedAt.After(a.CreatedAt) {
			return 1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func newTicketID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("apr_%d", time.Now().UnixNano())
	}
	return "apr_" + hex.EncodeToString(b[:])
}
