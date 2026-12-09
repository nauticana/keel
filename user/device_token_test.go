package user

import "testing"

func TestRegisterDeviceTokenReleasesItFromOtherAccounts(t *testing.T) {
	store := newMemStore(7, 8)
	svc := newLocalUserService(t, store)
	for _, u := range []int{7, 8} {
		if err := svc.RegisterDeviceToken(u, "I", "apns-1", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if d := store.devices["apns-1"]; d[7] || !d[8] {
		t.Fatalf("active by user = %v", d)
	}
}
