# Dynamic connection table

Run this example from the repository root with `go run ./examples/dynamic-connections`.
It uses simulated connections and prints one GETBULK response after each update.

To query the same table from another terminal, run

```sh
go run ./examples/dynamic-connections -interactive
```

The program prints a ready-to-run `snmpbulkwalk` command with the loopback
address and port. Run it in the other terminal. Press Enter in the first
terminal to advance to the next update, then repeat the command.

| Update | Connection IDs in each column |
| --- | --- |
| Start empty | None |
| Add 10 | 10 |
| Add 2 | 2, 10 |
| Remove 2 | 10 |
| Submit duplicate IDs | 10, the previous table |
| Clear | None |

The example uses the [documentation enterprise number](https://www.rfc-editor.org/rfc/rfc5612.html)
and the root `.1.3.6.1.4.1.32473.31`. The suffix `.1.0` gives the count.
The columns `.2.1.1` and `.2.1.2` contain IDs and labels. The scalar
`.3.0` follows the table even when there are no connections.

In an application, call `Replace` when the set of connections changes. Keep
stable row IDs and capture the values belonging to each update. A request
pins the current descriptors, and its getters can run after another update.
A walk can span multiple requests.
