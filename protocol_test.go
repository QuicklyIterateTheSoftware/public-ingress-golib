package publicingress

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestControlMessagesWireJSON(t *testing.T) {
	cases := []struct {
		name string
		msg  Message
		want string
	}{
		{
			name: "claim",
			msg:  Message{Op: OpClaim, Prefixes: []string{"/join", "/join/sh"}, Service: "nodes-control", Version: "1.0.0", Instance: "task-1"},
			want: `{"op":"claim","prefixes":["/join","/join/sh"],"service":"nodes-control","version":"1.0.0","instance":"task-1"}`,
		},
		{
			name: "claimed",
			msg:  Message{Op: OpClaimed, Prefixes: []string{"/join"}, Task: "ingress-1"},
			want: `{"op":"claimed","prefixes":["/join"],"task":"ingress-1"}`,
		},
		{
			name: "refused",
			msg:  Message{Op: OpRefused, Reason: CertificateExpired, Prefix: "/join"},
			want: `{"op":"refused","reason":"certificate-expired","prefix":"/join"}`,
		},
		{
			name: "release",
			msg:  Message{Op: OpRelease},
			want: `{"op":"release"}`,
		},
		{
			name: "revoked",
			msg:  Message{Op: OpRevoked, Prefixes: []string{"/join"}},
			want: `{"op":"revoked","prefixes":["/join"]}`,
		},
		{
			name: "goaway",
			msg:  Message{Op: OpGoaway},
			want: `{"op":"goaway"}`,
		},
		{
			name: "status request",
			msg:  Message{Op: OpStatus},
			want: `{"op":"status"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != tc.want {
				t.Fatalf("\n got %s\nwant %s", raw, tc.want)
			}
			var decoded Message
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Op != tc.msg.Op || decoded.Reason != tc.msg.Reason || decoded.Prefix != tc.msg.Prefix {
				t.Fatalf("round-trip mismatch: %+v vs %+v", decoded, tc.msg)
			}
		})
	}
}

func TestStatusMessageWireJSONAndOmitZero(t *testing.T) {
	started := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 29, 2, 0, 0, 123000000, time.UTC)
	since := time.Date(2026, 12, 29, 1, 30, 0, 0, time.UTC)

	msg := StatusMessage{
		Op: OpStatus,
		Status: Status{
			StartedAt: started,
			Now:       now,
			Paths: []PathStatus{
				{
					Host:          "nodes.public.example.test",
					Path:          "/join",
					Principal:     "application:nodes-control",
					Live:          true,
					LiveSince:     since,
					Sessions:      2,
					Requests:      42,
					LastRequestAt: now,
					Source:        "certificate",
					Remembered:    true,
				},
				{
					Host:      "qits.public.example.test",
					Path:      "/connect",
					Principal: "application:qits-idp",
					Live:      false,
					Sessions:  0,
					Requests:  0,
					Source:    "certificate",
				},
			},
			Conflicts: []ConflictStatus{
				{
					Host:     "qits.public.example.test",
					Path:     "/dup",
					Holder:   "application:a",
					Claimant: "application:b",
					Since:    since,
				},
			},
		},
	}

	raw, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}

	// Verify omitzero omits zero LiveSince, LastRequestAt, Remembered on the inactive path.
	s := string(raw)
	if !strings.Contains(s, `"op":"status"`) {
		t.Fatalf("missing op: %s", s)
	}
	parts := strings.Split(s, `"/connect"`)
	if len(parts) != 2 {
		t.Fatalf("unexpected JSON: %s", s)
	}
	inactive, _, _ := strings.Cut(parts[1], "}")
	for _, omitted := range []string{"liveSince", "lastRequestAt", "remembered"} {
		if strings.Contains(inactive, omitted) {
			t.Errorf("inactive path serialized zero field %q: %s", omitted, inactive)
		}
	}

	var decoded StatusMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Op != OpStatus || !decoded.Status.StartedAt.Equal(started) || !decoded.Status.Now.Equal(now) {
		t.Fatalf("decoded header: %+v", decoded)
	}
	if len(decoded.Status.Paths) != 2 || len(decoded.Status.Conflicts) != 1 {
		t.Fatalf("decoded counts: %+v", decoded.Status)
	}
	live := decoded.Status.Paths[0]
	if !live.Live || !live.LiveSince.Equal(since) || !live.LastRequestAt.Equal(now) || !live.Remembered || live.Sessions != 2 || live.Requests != 42 {
		t.Fatalf("decoded live path: %+v", live)
	}
	idle := decoded.Status.Paths[1]
	if idle.Live || !idle.LiveSince.IsZero() || !idle.LastRequestAt.IsZero() || idle.Remembered {
		t.Fatalf("decoded idle path: %+v", idle)
	}
	conflict := decoded.Status.Conflicts[0]
	if conflict.Holder != "application:a" || conflict.Claimant != "application:b" || !conflict.Since.Equal(since) {
		t.Fatalf("decoded conflict: %+v", conflict)
	}

	// Goaway interleaved on a status stream decodes with Op=="goaway" and zero StartedAt.
	var goaway StatusMessage
	if err := json.Unmarshal([]byte(`{"op":"goaway"}`), &goaway); err != nil {
		t.Fatal(err)
	}
	if goaway.Op != OpGoaway || !goaway.Status.StartedAt.IsZero() {
		t.Fatalf("decoded goaway into StatusMessage: %+v", goaway)
	}
}

func TestMessageAndStatusRemainSeparateTypes(t *testing.T) {
	// Message must not know status fields: unmarshaling a status payload into
	// Message discards status without error and re-marshaling carries only op.
	raw := []byte(`{"op":"status","status":{"startedAt":"2026-12-29T01:00:00Z","paths":[],"conflicts":[]}}`)
	var m Message
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	re, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if string(re) != `{"op":"status"}` {
		t.Fatalf("Message carried status fields: %s", re)
	}
}
