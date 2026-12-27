GoSNMPServer
======
[![Build Status](https://travis-ci.org/slayercat/GoSNMPServer.svg?branch=master)](https://travis-ci.org/slayercat/GoSNMPServer)
[![GoDoc](https://godoc.org/github.com/slayercat/GoSNMPServer?status.png)](https://godoc.org/github.com/slayercat/GoSNMPServer)
[![codecov](https://codecov.io/gh/slayercat/GoSNMPServer/branch/master/graph/badge.svg)](https://codecov.io/gh/slayercat/GoSNMPServer)

GoSNMPServer is an SNMP server library fully written in Go. It provides Server Get,
GetNext, GetBulk, Walk, BulkWalk, Set and Traps. It supports IPv4 and
IPv6, using __SNMPv2c__ or __SNMPv3__. Builds are tested against
linux/amd64 and linux/386.

TL;DR
-----
Build your own SNMP Server, try this:
```shell
go install github.com/slayercat/GoSNMPServer/cmd/gosnmpserver
$(go env GOPATH)/bin/gosnmpserver run-server
snmpwalk -v 3 -l authPriv  -n public -u testuser   -a md5 -A testauth -x des -X testpriv 127.0.0.1:1161 1
```

Quick Start
-----
```golang
import "github.com/gosnmp/gosnmp"
import "github.com/slayercat/GoSNMPServer"
import "github.com/slayercat/GoSNMPServer/mibImps"
```

```golang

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
```


Serve your own oids
-----
This library provides some common oid for use. See [mibImps](https://github.com/slayercat/GoSNMPServer/tree/master/mibImps) for code, See [![GoDoc](https://godoc.org/github.com/slayercat/GoSNMPServe/mibImpsr?status.png)](https://godoc.org/github.com/slayercat/GoSNMPServer/mibImps) here.


Append `GoSNMPServer.PDUValueControlItem` to your SubAgent OIDS:
```golang
{
    OID:      fmt.Sprintf("1.3.6.1.2.1.2.2.1.1.%d", ifIndex),
    Type:     gosnmp.Integer,
    OnGet:    func() (value interface{}, err error) { return GoSNMPServer.Asn1IntegerWrap(ifIndex), nil },
    Document: "ifIndex",
},
```
Supports Types:  See RFC-2578 FOR SMI
- Integer
- OctetString
- ObjectIdentifier
- IPAddress
- Counter32
- Gauge32
- TimeTicks
- Counter64
- Uinteger32
- OpaqueFloat
- OpaqueDouble

Could use wrap function for detect type error. See `GoSNMPServer.Asn1IntegerWrap` / `GoSNMPServer.Asn1IntegerUnwrap` and so on.

Dynamic OIDs and subtrees
-----
For a table that grows or shrinks while the agent is running, publish a
complete set of instances with `DynamicTable.Replace`. The
[connection table example](examples/dynamic-connections) includes a local
UDP server and a walk command.

```go
table := GoSNMPServer.NewDynamicTable()
sub := &GoSNMPServer.SubAgent{
    CommunityIDs: []string{"public"},
    OpenReadView: table.OpenReadView,
}

// Call again when connections change. Keep each connection's row ID stable.
if err := table.Replace(items); err != nil {
    return err // The previous snapshot remains available.
}
```

Each nonempty GET, GETNEXT or GETBULK uses one snapshot. A walk may span
several requests. Capture immutable values in the getters if they must reflect
the same instant. Pass additional object OIDs to `Replace` to keep public
columns visible even with no instances.

`OpenReadView` takes over all reads for the sub-agent. To serve a table
alongside static handlers, leave that field unset and mount the table on an
exclusive prefix in `OIDs`.

```go
sub.OpenReadView = nil
sub.OIDs = []*GoSNMPServer.PDUValueControlItem{
    staticBefore,
    {OID: "1.3.6.1.4.1.32473.31", DynamicTable: table},
    staticAfter,
}
```

Use full instance OIDs below the prefix. An alternative for data generated
on demand is an `OnDynamicSubtree` callback on the root. It runs at most once
per request, on first access. It can return an empty list or `ErrNoData` to
continue walking at the next sibling. Root and row permissions both apply.
Subtree providers return concrete instances. Nested providers and overlapping
registrations are rejected. Only the registered handlers serve SET, Trap
and Inform.

### Updating registered handlers

Set `SubAgent.OIDsGenerator` to build the entire handler list. The server
calls `sub.SyncConfig()` at startup. Call it again when the registrations
change. Generation and validation happen before publication. On failure,
`SyncConfig` returns an error and leaves the previous handlers in service.

| Configuration | Nonempty GET, GETNEXT and GETBULK | SET, Trap and Inform |
| --- | --- | --- |
| `OIDs` | Registered handlers and mounted subtrees | Registered handlers |
| `OIDsGenerator` | Latest successful registration, including any subtrees | Latest successful registration |
| `OpenReadView` with either source | The custom view owns every binding, even on a miss or error | Latest successful registration |

An explicit `OpenReadView` still allows `SyncConfig` to load generated write
and notification handlers. Returning a missing object from the view never
triggers another lookup in the registry.

Registered GET and GETNEXT handlers have the same behavior whether listed
in `OIDs`, generated, or served next to a subtree. A failing getter returns
a string beginning with `ERROR` by default. Set `UserErrorMarkPacket` to report
`genErr`. GETBULK and read-only subtree rows always report getter failures
as `genErr` with the failing binding's index.

### Migrating from OIDsSyncOnWalkStart

`OIDsSyncOnWalkStart` is deprecated. SNMP has no walk-start signal. Remove
the flag and call `sub.SyncConfig()` when handlers change. For changing
read-only rows, call `table.Replace(items)` on updates. To acquire data
for each request, use `OpenReadView` or a local `OnDynamicSubtree` callback.

For compatibility, the flag still invokes the generator once per nonempty
read when no custom view is set. The result updates only the read snapshot.
It leaves `sub.OIDs`, `NextPDU`, SET and notification handlers unchanged.
If generation fails, reads use the last successful snapshot, including an
empty one. A successful `SyncConfig` also resets this fallback. With both
`OpenReadView` and a generator, the flag is ignored and `SyncConfig` logs
a warning once per sub-agent.

Thanks
-----
This library is based on **[soniah/gosnmp](https://github.com/soniah/gosnmp)** for encoder / decoders. 
