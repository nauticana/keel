package user

import (
	"strconv"

	"github.com/nauticana/keel/actiontoken"
	"github.com/nauticana/keel/common"
)

// staffInvite is what an invitation link carries beside its token.
type staffInvite struct {
	PartnerID int64    `json:"partnerId"`
	ActorID   int      `json:"actorId"`
	Roles     []string `json:"roles"`
}

// binding ties a token to the exact serialized invite.
func (v staffInvite) binding(payload string) actiontoken.Binding {
	return actiontoken.Binding{Action: actionStaffInvite, ResourceKey: "partner/" + strconv.FormatInt(v.PartnerID, 10), Digest: common.Sha256Hex(payload)}
}
