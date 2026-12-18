package reset

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/scheduler"
	"github.com/aws/aws-sdk-go-v2/service/scheduler/types"
)

// SchedulerAPI is the part of the EventBridge Scheduler client Scheduler uses.
type SchedulerAPI interface {
	CreateSchedule(context.Context, *scheduler.CreateScheduleInput, ...func(*scheduler.Options)) (*scheduler.CreateScheduleOutput, error)
	DeleteSchedule(context.Context, *scheduler.DeleteScheduleInput, ...func(*scheduler.Options)) (*scheduler.DeleteScheduleOutput, error)
}

// Scheduler sets one-time EventBridge Scheduler timers in the stack's schedule group. Each
// invokes TargetARN (the API Lambda) with RoleARN, the role allowed to invoke only that
// function, and deletes itself after it has run.
type Scheduler struct {
	Client    SchedulerAPI
	Group     string
	TargetARN string
	RoleARN   string
}

// Create sets the timer at(yyyy-mm-ddThh:mm:ss) in UTC, with no flexible window.
func (s *Scheduler) Create(ctx context.Context, name string, at time.Time, input []byte) error {
	_, err := s.Client.CreateSchedule(ctx, &scheduler.CreateScheduleInput{
		Name:                       aws.String(name),
		GroupName:                  aws.String(s.Group),
		ScheduleExpression:         aws.String("at(" + at.UTC().Format("2006-01-02T15:04:05") + ")"),
		ScheduleExpressionTimezone: aws.String("UTC"),
		FlexibleTimeWindow:         &types.FlexibleTimeWindow{Mode: types.FlexibleTimeWindowModeOff},
		ActionAfterCompletion:      types.ActionAfterCompletionDelete,
		Target: &types.Target{
			Arn:     aws.String(s.TargetARN),
			RoleArn: aws.String(s.RoleARN),
			Input:   aws.String(string(input)),
		},
	})
	return err
}

// Delete removes the timer; one already gone (it ran, or was deleted) is fine.
func (s *Scheduler) Delete(ctx context.Context, name string) error {
	_, err := s.Client.DeleteSchedule(ctx, &scheduler.DeleteScheduleInput{Name: aws.String(name), GroupName: aws.String(s.Group)})
	var missing *types.ResourceNotFoundException
	if errors.As(err, &missing) {
		return nil
	}
	return err
}
