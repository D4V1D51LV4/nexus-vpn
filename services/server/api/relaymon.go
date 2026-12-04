package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"nexusvpn/shared/protocol"
)

// RelayTarget é um relay configurado; AdminURL (interno) expõe /healthz e /stats.
type RelayTarget struct {
	Info     protocol.RelayInfo
	AdminURL string
}

// RelayMonitor faz health check periódico dos relays para o painel.
type RelayMonitor struct {
	mu      sync.Mutex
	targets []RelayTarget
	status  map[string]protocol.RelayStatus
	client  *http.Client
}

func NewRelayMonitor(t []RelayTarget) *RelayMonitor {
	return &RelayMonitor{targets: t, status: map[string]protocol.RelayStatus{}, client: &http.Client{Timeout: 5 * time.Second}}
}

func (m *RelayMonitor) Run(ctx context.Context, every time.Duration) {
	m.checkAll(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.checkAll(ctx)
		}
	}
}

func (m *RelayMonitor) checkAll(ctx context.Context) {
	for _, t := range m.targets {
		st := protocol.RelayStatus{RelayInfo: t.Info, CheckedAt: time.Now().UTC()}
		if t.AdminURL == "" {
			st.Error = "sem URL de administração configurada"
		} else if req, err := http.NewRequestWithContext(ctx, "GET", t.AdminURL+"/stats", nil); err == nil {
			resp, err := m.client.Do(req)
			if err != nil {
				st.Error = err.Error()
			} else {
				var body struct {
					Clients int    `json:"clients"`
					RxBytes uint64 `json:"rx_bytes"`
					TxBytes uint64 `json:"tx_bytes"`
				}
				if resp.StatusCode == 200 && json.NewDecoder(resp.Body).Decode(&body) == nil {
					st.Healthy, st.Clients, st.RxBytes, st.TxBytes = true, body.Clients, body.RxBytes, body.TxBytes
				} else {
					st.Error = "resposta inválida: " + resp.Status
				}
				resp.Body.Close()
			}
		}
		m.mu.Lock()
		m.status[t.Info.ID] = st
		m.mu.Unlock()
	}
}

func (m *RelayMonitor) Status() []protocol.RelayStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]protocol.RelayStatus, 0, len(m.targets))
	for _, t := range m.targets {
		if st, ok := m.status[t.Info.ID]; ok {
			out = append(out, st)
		} else {
			out = append(out, protocol.RelayStatus{RelayInfo: t.Info})
		}
	}
	return out
}
