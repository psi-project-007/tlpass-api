package reset

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/scheduler"
	"github.com/aws/aws-sdk-go-v2/service/scheduler/types"
)

type fakeScheduler struct {
	created *scheduler.CreateScheduleInput
	deleted *scheduler.DeleteScheduleInput
}

func (f *fakeScheduler) CreateSchedule(_ context.Context, in *scheduler.CreateScheduleInput, _ ...func(*scheduler.Options)) (*scheduler.CreateScheduleOutput, error) {
	f.created = in
	return &scheduler.CreateScheduleOutput{}, nil
}

func (f *fakeScheduler) DeleteSchedule(_ context.Context, in *scheduler.DeleteScheduleInput, _ ...func(*scheduler.Options)) (*scheduler.DeleteScheduleOutput, error) {
	f.deleted = in
	return nil, &types.ResourceNotFoundException{}
}

// TPASS-149 AC1: a one-time at() schedule in UTC that deletes itself and invokes the API
// Lambda with the scheduler role; deleting one that is gone is fine.
func TestScheduler(t *testing.T) {
	f := &fakeScheduler{}
	s := &Scheduler{Client: f, Group: "tlpass-dev-resets", TargetARN: "arn:lambda", RoleARN: "arn:role"}
	at := time.Date(2026, 12, 21, 10, 0, 5, 0, time.FixedZone("x", 3600))
	if err := s.Create(context.Background(), "mfa-u-1", at, []byte(`{"tlpassReset":{}}`)); err != nil {
		t.Fatal(err)
	}
	c := f.created
	if aws.ToString(c.ScheduleExpression) != "at(2026-12-21T09:00:05)" || aws.ToString(c.ScheduleExpressionTimezone) != "UTC" ||
		c.ActionAfterCompletion != types.ActionAfterCompletionDelete || c.FlexibleTimeWindow.Mode != types.FlexibleTimeWindowModeOff ||
		aws.ToString(c.GroupName) != "tlpass-dev-resets" || aws.ToString(c.Name) != "mfa-u-1" ||
		aws.ToString(c.Target.Arn) != "arn:lambda" || aws.ToString(c.Target.RoleArn) != "arn:role" || aws.ToString(c.Target.Input) != `{"tlpassReset":{}}` {
		t.Fatalf("create %+v", c)
	}
	if err := s.Delete(context.Background(), "mfa-u-1"); err != nil || aws.ToString(f.deleted.GroupName) != "tlpass-dev-resets" {
		t.Fatalf("delete: %v", err)
	}
}
