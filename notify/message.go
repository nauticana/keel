package notify

import (
	"encoding/json"
	"fmt"
)

// Message is the channel-independent content of one notification. PartnerID
// scopes the recipient suppression check; 0 consults only fleet-wide entries.
// Channel, when set, is the only channel delivered on: preferences and the
// type's channels are skipped, Addressable still applies.
type Message struct {
	PartnerID int64
	Channel   string
	Title     string
	Body      string
	Data      map[string]string
}

// columns returns the data and partner_id column values; either may be NULL.
func (m Message) columns() (dataJSON, partnerID any, err error) {
	if len(m.Data) > 0 {
		b, err := json.Marshal(m.Data)
		if err != nil {
			return nil, nil, fmt.Errorf("notify: marshal data: %w", err)
		}
		dataJSON = string(b)
	}
	if m.PartnerID > 0 {
		partnerID = m.PartnerID
	}
	return dataJSON, partnerID, nil
}
