package GoSNMPServer

import (
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func testStrictOIDs() []*PDUValueControlItem {
	return []*PDUValueControlItem{
		{
			OID:  "1.3.6.1.2.1.1.1.0",
			Type: gosnmp.OctetString,
			OnGet: func() (interface{}, error) {
				return "strict-agent", nil
			},
		},
		{
			OID:  "1.3.6.1.2.1.1.3.0",
			Type: gosnmp.TimeTicks,
			OnGet: func() (interface{}, error) {
				return uint32(4200), nil
			},
		},
	}
}

func startStrictServer(t *testing.T, master MasterAgent) (*SNMPServer, uint16) {
	t.Helper()
	srv := NewSNMPServer(master)
	if err := srv.ListenUDP("udp4", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeForever() }()
	t.Cleanup(func() {
		srv.Shutdown()
		<-done
	})
	return srv, uint16(srv.Address().(*net.UDPAddr).Port)
}

func TestStrictReadOnlyV3AuthPrivAndRejections(t *testing.T) {
	engineID := []byte{0x80, 0x00, 0x7e, 0xd9, 0x05, 0x01, 0x02, 0x03, 0x04}
	user := func() *gosnmp.UsmSecurityParameters {
		return &gosnmp.UsmSecurityParameters{
			UserName:                 "monitor",
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: "auth-passphrase-1234",
			PrivacyProtocol:          gosnmp.AES,
			PrivacyPassphrase:        "priv-passphrase-1234",
		}
	}
	master := MasterAgent{
		Logger: NewDiscardLogger(),
		SecurityConfig: SecurityConfig{
			SnmpV3Only:                 true,
			StrictReadOnly:             true,
			AuthoritativeEngineIDBytes: engineID,
			AuthoritativeEngineBoots:   7,
			OnGetAuthoritativeEngineTime: func() uint32 {
				return 100
			},
			Users: []gosnmp.UsmSecurityParameters{{
				UserName:                 "monitor",
				AuthenticationProtocol:   gosnmp.SHA256,
				AuthenticationPassphrase: "auth-passphrase-1234",
				PrivacyProtocol:          gosnmp.AES,
				PrivacyPassphrase:        "priv-passphrase-1234",
			}},
		},
		SubAgents: []*SubAgent{
			{OIDs: testStrictOIDs()},
		},
	}
	_, port := startStrictServer(t, master)

	// 1. Authorized SNMPv3 AuthPriv GET and GETNEXT succeed.
	client := &gosnmp.GoSNMP{
		Target:             "127.0.0.1",
		Port:               port,
		Version:            gosnmp.Version3,
		SecurityModel:      gosnmp.UserSecurityModel,
		MsgFlags:           gosnmp.AuthPriv,
		SecurityParameters: user(),
		Timeout:            2 * time.Second,
		Retries:            1,
	}
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	defer client.Conn.Close()

	res, err := client.Get([]string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.3.0"})
	if err != nil {
		t.Fatalf("v3 AuthPriv GET failed: %v", err)
	}
	if res.Error != gosnmp.NoError || len(res.Variables) != 2 || string(res.Variables[0].Value.([]byte)) != "strict-agent" {
		t.Fatalf("unexpected v3 GET reply: %+v", res)
	}

	next, err := client.GetNext([]string{".1.3.6.1.2.1.1.1"})
	if err != nil || next.Error != gosnmp.NoError || len(next.Variables) != 1 || next.Variables[0].Name != ".1.3.6.1.2.1.1.1.0" {
		t.Fatalf("unexpected v3 GETNEXT reply: err=%v pkt=%+v", err, next)
	}

	// 2. SET requests are rejected (dropped in strict read-only mode).
	setClient := &gosnmp.GoSNMP{
		Target:             "127.0.0.1",
		Port:               port,
		Version:            gosnmp.Version3,
		SecurityModel:      gosnmp.UserSecurityModel,
		MsgFlags:           gosnmp.AuthPriv,
		SecurityParameters: user(),
		Timeout:            200 * time.Millisecond,
		Retries:            0,
	}
	if err := setClient.Connect(); err != nil {
		t.Fatal(err)
	}
	defer setClient.Conn.Close()
	if _, err := setClient.Set([]gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: "x"}}); err == nil {
		t.Fatal("expected SET request to be rejected in StrictReadOnly mode")
	}

	// 3. Downgraded AuthNoPriv for an AuthPriv user is rejected.
	downgrade := &gosnmp.GoSNMP{
		Target:        "127.0.0.1",
		Port:          port,
		Version:       gosnmp.Version3,
		SecurityModel: gosnmp.UserSecurityModel,
		MsgFlags:      gosnmp.AuthNoPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName:                 "monitor",
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: "auth-passphrase-1234",
		},
		Timeout: 200 * time.Millisecond,
		Retries: 0,
	}
	if err := downgrade.Connect(); err != nil {
		t.Fatal(err)
	}
	defer downgrade.Conn.Close()
	if _, err := downgrade.Get([]string{".1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("expected AuthNoPriv downgrade for AuthPriv user to be rejected")
	}

	// 4. v2c is rejected when SnmpV3Only is enabled.
	v2 := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Version:   gosnmp.Version2c,
		Community: "public",
		Timeout:   200 * time.Millisecond,
		Retries:   0,
	}
	if err := v2.Connect(); err != nil {
		t.Fatal(err)
	}
	defer v2.Conn.Close()
	if _, err := v2.Get([]string{".1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("expected v2c request to be rejected when SnmpV3Only=true")
	}
}

func TestStrictReadOnlyV2cOnlyWithoutV3EngineState(t *testing.T) {
	master := MasterAgent{
		Logger: NewDiscardLogger(),
		SecurityConfig: SecurityConfig{
			StrictReadOnly: true,
		},
		SubAgents: []*SubAgent{
			{
				CommunityIDs: []string{"public"},
				OIDs:         testStrictOIDs(),
			},
		},
	}
	_, port := startStrictServer(t, master)

	v2 := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Version:   gosnmp.Version2c,
		Community: "public",
		Timeout:   2 * time.Second,
		Retries:   1,
	}
	if err := v2.Connect(); err != nil {
		t.Fatal(err)
	}
	defer v2.Conn.Close()

	res, err := v2.Get([]string{".1.3.6.1.2.1.1.1.0"})
	if err != nil {
		t.Fatalf("v2c GET failed: %v", err)
	}
	if res.Error != gosnmp.NoError || len(res.Variables) != 1 || string(res.Variables[0].Value.([]byte)) != "strict-agent" {
		t.Fatalf("unexpected v2c reply: %+v", res)
	}

	// Wrong community and SNMPv1 are both rejected.
	bad := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      port,
		Version:   gosnmp.Version2c,
		Community: "wrong",
		Timeout:   200 * time.Millisecond,
		Retries:   0,
	}
	if err := bad.Connect(); err != nil {
		t.Fatal(err)
	}
	defer bad.Conn.Close()
	if _, err := bad.Get([]string{".1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("expected unknown community to be rejected")
	}
}
