/*
GoSNMPServer is an SNMP server library fully written in Go. It **WILL** provides Server Get,
GetNext, GetBulk, Walk, BulkWalk, Set and Traps. It supports IPv4 and
IPv6, using __SNMPv2c__ or __SNMPv3__. Builds are tested against
linux/amd64 and linux/386.

Build your own SNMP Server, try this:

	go install github.com/slayercat/GoSNMPServer/cmd/gosnmpserver
	$(go env GOPATH)/bin/gosnmpserver run-server
	snmpwalk -v 3 -l authPriv  -n public -u testuser   -a md5 -A testauth -x des -X testpriv 127.0.0.1:1161 1

Some Code Here:

	import "github.com/gosnmp/gosnmp"
	import "github.com/slayercat/GoSNMPServer"
	import "github.com/slayercat/GoSNMPServer/mibImps"


	master := GoSNMPServer.MasterAgent{
		Logger: GoSNMPServer.NewDefaultLogger(),
		SecurityConfig: GoSNMPServer.SecurityConfig{
			AuthoritativeEngineBoots: 1,
			Users: []gosnmp.UsmSecurityParameters{
				{
					UserName:                 c.String("v3Username"),
					AuthenticationProtocol:   gosnmp.MD5,
					PrivacyProtocol:          gosnmp.DES,
					AuthenticationPassphrase: c.String("v3AuthenticationPassphrase"),
					PrivacyPassphrase:        c.String("v3PrivacyPassphrase"),
				},
			},
		},
		SubAgents: []*GoSNMPServer.SubAgent{
			{
				CommunityIDs: []string{c.String("community")},
				OIDs:         mibImps.All(),
			},
		},
	}
	server := GoSNMPServer.NewSNMPServer(master)
	err := server.ListenUDP("udp", "127.0.0.1:1161")
	if err != nil {
		logger.Errorf("Error in listen: %+v", err)
	}
	server.ServeForever()

# Serve your own oids

This library provides some common oid for use.  See godoc for details.

See https://github.com/slayercat/GoSNMPServer/tree/master/mibImps for code.

Append `GoSNMPServer.PDUValueControlItem` to your SubAgent OIDS:

	{
		OID:      fmt.Sprintf("1.3.6.1.2.1.2.2.1.1.%d", ifIndex),
		Type:     gosnmp.Integer,
		OnGet:    func() (value interface{}, err error) { return GoSNMPServer.Asn1IntegerWrap(ifIndex), nil },
		Document: "ifIndex",
	},

# Dynamic MIBs

Use DynamicTable to publish successive snapshots of a read-only MIB.
Each nonempty GET, GETNEXT or GETBULK pins one snapshot. A walk may issue
several requests, so keep row IDs stable across updates.

	table := GoSNMPServer.NewDynamicTable()
	sub.OpenReadView = table.OpenReadView
	err := table.Replace(items)

Replace copies the descriptors and validates the new index before publishing.
Getters run when a binding is read. Capture immutable values in each getter
when a request needs a consistent set of values as well as stable OIDs.
The examples/dynamic-connections program demonstrates insertions and removals.

For a custom backend, set SubAgent.OpenReadView to your own function.
The view handles all reads for the sub-agent, including any static OIDs you
want to expose. Get looks up an exact name. Next returns the first visible
successor in numeric OID order. Return gosnmp.NoError with NoSuchObject or
NoSuchInstance for a GET miss, or with EndOfMibView at the end of a walk.
Return gosnmp.GenErr for a backend failure. Close runs before encoding, so
copy values that would become invalid when you release the snapshot.

For a complete handler registry, set SubAgent.OIDsGenerator and call
sub.SyncConfig when registrations change. The server calls it at startup.
A successful call publishes the handlers together. A failed call leaves the
previous registry in service. To combine a DynamicTable with registered
objects, mount it on a PDUValueControlItem and leave OpenReadView unset.

If OpenReadView and OIDsGenerator are both set, the view owns every read.
A miss or error ends that lookup. SyncConfig still loads the generated
SET, Trap and Inform handlers. The deprecated OIDsSyncOnWalkStart flag is
ignored in this combination. Without a custom view, that flag generates a
read-only snapshot per nonempty request and leaves registrations unchanged.

Successful reads may contain more than 255 bindings. GoSNMP stores ErrorIndex
in a uint8. If a read fails at binding 256 or later, the server logs the
position and returns tooBig with index zero so the caller can retry in
smaller batches.
*/
package GoSNMPServer
