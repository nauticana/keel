package model

// ConstantEntry is one value of a constant with the caption a client shows.
type ConstantEntry struct {
	Value   string `json:"value"`
	Caption string `json:"caption"`
}
