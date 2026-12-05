package daemon

import "testing"

func TestUserAPIWhitelist(t *testing.T) {
	allow := []string{"/v1/networks", "/v1/networks/abc/invites", "/v1/devices/x/revoke", "/v1/me", "/v1/networks?x=1"}
	deny := []string{"/v1/admin/users", "/v1/auth/login", "/v1/networks/../admin/users", "/v1/device/netmap", "/v1/networksX", "/", "/v1/me/../admin"}
	for _, p := range allow {
		if !userAPIAllowed(p) {
			t.Errorf("deveria permitir %s", p)
		}
	}
	for _, p := range deny {
		if userAPIAllowed(p) {
			t.Errorf("deveria negar %s", p)
		}
	}
}
