package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TPASS-149, TPASS-148: one pending reset at a time, cleared only by its own schedule name;
// the 5th wrong recovery key in a row blocks for an hour, once. Fake data only.
func TestResetStoreContract(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			r := PendingReset{Type: "mfa", ScheduleName: "tlpass-reset-mfa-rs1", StartedAt: "2026-12-18T10:00:00Z",
				CompletesAt: "2026-12-21T10:00:00Z", CancelTokenHash: "th"}
			if err := s.StartPendingReset(ctx, "rs1", r); !errors.Is(err, ErrNotFound) {
				t.Fatalf("no profile: %v", err)
			}
			if _, err := s.AddRecoveryFailure(ctx, "rs1", now); !errors.Is(err, ErrNotFound) {
				t.Fatalf("count without profile: %v", err)
			}
			if err := s.CreateSignup(ctx, "rs1", "rse1", "2026-12-18T10:00:00Z", Verification{}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartPendingReset(ctx, "rs1", r); !errors.Is(err, ErrNotFound) {
				t.Fatalf("before setup: %v", err)
			}
			p := Profile{KDF: DefaultKDF, Slots: Slots{Master: "m", Recovery: "r"}, RecoveryVerifierHash: "h",
				Settings: DefaultSettings, CreatedAt: "2026-12-18T10:00:00Z"}
			if err := s.CreateProfile(ctx, "rs1", "rse1", p); err != nil {
				t.Fatal(err)
			}
			if err := s.StartPendingReset(ctx, "rs1", r); err != nil {
				t.Fatal(err)
			}
			if err := s.StartPendingReset(ctx, "rs1", r); !errors.Is(err, ErrExists) {
				t.Fatalf("second start: %v", err)
			}
			got, _ := s.GetProfile(ctx, "rs1")
			if got.PendingReset == nil || *got.PendingReset != r || got.Slots.Master != "m" {
				t.Fatalf("pending %+v", got)
			}
			if err := s.AnnouncePendingReset(ctx, "rs1", "other"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("announce another schedule: %v", err)
			}
			if err := s.ClearPendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatal(err)
			}
			quiet := r
			quiet.Unannounced, quiet.RetryTimer = true, r.ScheduleName+"-r1"
			if err := s.StartPendingReset(ctx, "rs1", quiet); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "rs1"); got.PendingReset == nil || *got.PendingReset != quiet {
				t.Fatalf("unannounced %+v", got.PendingReset)
			}
			if err := s.AnnouncePendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatal(err)
			}
			want := quiet
			want.Unannounced = false
			if got, _ := s.GetProfile(ctx, "rs1"); got.PendingReset == nil || *got.PendingReset != want {
				t.Fatalf("announced %+v", got.PendingReset)
			}
			if err := s.ClearPendingReset(ctx, "rs1", "other"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("clear another schedule: %v", err)
			}
			if err := s.ClearPendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatal(err)
			}
			if err := s.ClearPendingReset(ctx, "rs1", r.ScheduleName); !errors.Is(err, ErrNotFound) {
				t.Fatalf("clear twice: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "rs1"); got.PendingReset != nil {
				t.Fatalf("cleared %+v", got.PendingReset)
			}
			// The owner's cancel removes a waiting reset, but not one whose timer is firing.
			if err := s.StartPendingReset(ctx, "rs1", r); err != nil {
				t.Fatal(err)
			}
			if err := s.FirePendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatal(err)
			}
			if err := s.CancelPendingReset(ctx, "rs1", r.ScheduleName); !errors.Is(err, ErrFiring) {
				t.Fatalf("cancel while firing: %v", err)
			}
			if err := s.CancelPendingReset(ctx, "rs1", "other"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("cancel another schedule: %v", err)
			}
			if err := s.ClearPendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatal(err)
			}
			if err := s.StartPendingReset(ctx, "rs1", r); err != nil {
				t.Fatal(err)
			}
			if err := s.CancelPendingReset(ctx, "rs1", r.ScheduleName); err != nil {
				t.Fatalf("cancel: %v", err)
			}
			if got, _ := s.GetProfile(ctx, "rs1"); got.PendingReset != nil {
				t.Fatalf("cancelled %+v", got.PendingReset)
			}

			for i := 1; i < MaxRecoveryAttempts; i++ {
				if blocked, err := s.AddRecoveryFailure(ctx, "rs1", now); err != nil || blocked {
					t.Fatalf("failure %d: %v %v", i, blocked, err)
				}
			}
			if got, _ := s.GetProfile(ctx, "rs1"); got.RecoveryAttempts != MaxRecoveryAttempts-1 || got.RecoveryBlocked(now) {
				t.Fatalf("before the limit %+v", got.ResetState)
			}
			if blocked, err := s.AddRecoveryFailure(ctx, "rs1", now); err != nil || !blocked {
				t.Fatalf("5th failure: %v %v", blocked, err)
			}
			got, _ = s.GetProfile(ctx, "rs1")
			if !got.RecoveryBlocked(now.Add(59*time.Minute)) || got.RecoveryBlocked(now.Add(time.Hour)) || got.RecoveryAttempts != 0 {
				t.Fatalf("blocked %+v", got.ResetState)
			}
			if err := s.ResetRecoveryFailures(ctx, "rs1"); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetProfile(ctx, "rs1"); got.RecoveryBlocked(now) || got.RecoveryAttempts != 0 {
				t.Fatalf("reset %+v", got.ResetState)
			}
			if err := s.ResetRecoveryFailures(ctx, "nobody"); err != nil {
				t.Fatalf("reset without profile: %v", err)
			}
		})
	}
}
