package alerts

import (
	"context"
	"log/slog"
)

// OperationalAlert contains safe, non-sensitive metadata ONLY.
// External channels (Telegram / WhatsApp in Phase 4) must never receive secrets,
// credentials, GPS coordinates, selfies, or message content.
type OperationalAlert struct {
	Severity  string
	Component string
	EventCode string
	SafeNote  string
}

// Notifier is the foundation interface wired to Telegram / WhatsApp in Phase 4.
type Notifier interface {
	SendOperational(ctx context.Context, alert OperationalAlert) error
}

// LogNotifier is the Phase 1 safe default implementation (structured logs only).
type LogNotifier struct {
	Logger *slog.Logger
}

func (n *LogNotifier) SendOperational(_ context.Context, alert OperationalAlert) error {
	if n.Logger != nil {
		n.Logger.Warn("operational_alert",
			"severity", alert.Severity,
			"component", alert.Component,
			"event_code", alert.EventCode,
			"note", alert.SafeNote,
		)
	}
	return nil
}
