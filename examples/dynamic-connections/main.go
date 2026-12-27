// A dynamic connection table for GoSNMPServer's request-scoped ReadView.
// The example uses synthetic, public data. All rows have stable positive IDs.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"

	"github.com/gosnmp/gosnmp"
	server "github.com/slayercat/GoSNMPServer"
)

const (
	root          = ".1.3.6.1.4.1.32473.31"
	countObject   = root + ".1"
	idColumn      = root + ".2.1.1"
	labelColumn   = root + ".2.1.2"
	serviceObject = root + ".3"
)

type connection struct {
	id    int32
	label string
}

// Capture each value in a new closure. An old view can outlive the next update.
func instance(name string, typ gosnmp.Asn1BER, value interface{}) *server.PDUValueControlItem {
	return &server.PDUValueControlItem{
		OID: name, Type: typ,
		OnGet: func() (interface{}, error) { return value, nil },
	}
}

func publish(table *server.DynamicTable, rows []connection) error {
	items := []*server.PDUValueControlItem{
		instance(countObject+".0", gosnmp.Integer, len(rows)),
		instance(serviceObject+".0", gosnmp.OctetString, "example-service"),
	}
	for _, row := range rows {
		if row.id <= 0 {
			return fmt.Errorf("invalid connection ID %d", row.id)
		}
		suffix := "." + strconv.FormatInt(int64(row.id), 10)
		items = append(items,
			instance(idColumn+suffix, gosnmp.Integer, int(row.id)),
			instance(labelColumn+suffix, gosnmp.OctetString, row.label),
		)
	}
	// Keep the two columns visible even while there are no connections.
	return table.Replace(items, idColumn, labelColumn)
}

func agent(t *server.DynamicTable) *server.MasterAgent {
	return &server.MasterAgent{SubAgents: []*server.SubAgent{{
		CommunityIDs: []string{"public"}, OpenReadView: t.OpenReadView,
	}}}
}

func main() {
	interactive := flag.Bool("interactive", false, "serve on loopback and wait for Enter after each change")
	flag.Parse()
	data := server.NewDynamicTable()
	if err := publish(data, nil); err != nil {
		log.Fatal(err)
	}
	m := agent(data)
	if err := m.ReadyForWork(); err != nil {
		log.Fatal(err)
	}
	if *interactive {
		srv := server.NewSNMPServer(*agent(data))
		if err := srv.ListenUDP("udp4", "127.0.0.1:0"); err != nil {
			log.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- srv.ServeForever() }()
		defer func() {
			srv.Shutdown()
			if err := <-done; err != nil {
				log.Print(err)
			}
		}()
		fmt.Printf("snmpbulkwalk -v2c -c public -On %s %s\n", srv.Address(), root)
	}
	input := bufio.NewScanner(os.Stdin)
	for _, step := range []struct {
		label string
		rows  []connection
	}{
		{"empty", nil},
		{"add 10", []connection{{10, "beta"}}},
		{"add 2", []connection{{10, "beta"}, {2, "alpha"}}},
		{"remove 2", []connection{{10, "beta"}}},
		{"reject duplicates", []connection{{4, "left"}, {4, "right"}}},
		{"empty again", nil},
	} {
		fmt.Printf("\n%s\n", step.label)
		if err := publish(data, step.rows); err != nil {
			fmt.Println("kept previous table:", err)
		}
		reply, err := m.ResponseForPkt(&gosnmp.SnmpPacket{Version: gosnmp.Version2c,
			Community: "public", PDUType: gosnmp.GetBulkRequest, MaxRepetitions: 12,
			Variables: []gosnmp.SnmpPDU{{Name: root, Type: gosnmp.Null}},
		})
		if err != nil {
			log.Print(err)
			return
		}
		for _, v := range reply.Variables {
			if v.Type != gosnmp.EndOfMibView {
				fmt.Println(v.Name, v.Value)
			}
		}
		if *interactive {
			fmt.Println("Press Enter to continue.")
			if !input.Scan() {
				return
			}
		}
	}
}
