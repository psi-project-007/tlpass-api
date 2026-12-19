package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// DeviceStore keeps the devices an account has logged in from (TLP-010): one DEVICE#<hash>
// record per device, the hash being the SHA-256 of the random id the portal keeps in the
// browser. Nothing else about the device is kept.
type DeviceStore interface {
	// AddDevice records the device and reports whether it was new; a known one changes nothing.
	AddDevice(ctx context.Context, userID, deviceHash, at string) (bool, error)
}

const devicePrefix = "DEVICE#"

func (d *Dynamo) AddDevice(ctx context.Context, userID, deviceHash, at string) (bool, error) {
	// No device record lands after an account deletion listed the keys (see fence.go).
	err := d.fencedWrite(ctx, d.signInFenceCheck(userID, time.Now()), &types.Put{
		TableName: &d.Table,
		Item: map[string]types.AttributeValue{
			"PK":          &types.AttributeValueMemberS{Value: userPK(userID)},
			"SK":          &types.AttributeValueMemberS{Value: devicePrefix + deviceHash},
			"firstSeenAt": &types.AttributeValueMemberS{Value: at},
		},
		ConditionExpression: aws.String("attribute_not_exists(SK)"),
	})
	if errors.Is(err, ErrExists) {
		return false, nil
	}
	return err == nil, err
}

// memDevices holds Memory's device records apart from its other maps.
var memDevices sync.Map // *Memory -> *sync.Map of userID + "/" + hash

func (m *Memory) AddDevice(_ context.Context, userID, deviceHash, _ string) (bool, error) {
	if m.signInsFenced(userID, time.Now()) {
		return false, ErrClosed
	}
	all, _ := memDevices.LoadOrStore(m, &sync.Map{})
	_, known := all.(*sync.Map).LoadOrStore(userID+"/"+deviceHash, true)
	return !known, nil
}
