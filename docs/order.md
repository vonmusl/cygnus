# Order

**How the records a node signs follow one another, with no clock unless the application wants one.**

---

## 💡 About

🔢 `crates/cygnus-core/src/order/` gives every record a node signs an `Order` (spec 007, FR-020): two numbers, an **epoch** and a **count**, compared epoch first. Of two records of one key, the one of the greater order is the newer. cygnus gives the numbers no meaning of its own: they only order.

🧩 **An interface, two orderings.** The `Ordering` trait gives the next order — greater than every one it gave or was told of — and is told of an order seen elsewhere (`pass`). cygnus ships two, and the application picks one at bind, or brings its own:

- **`Timeless`**, the default. The epoch is a number the application keeps across restarts and raises at each one; the count runs in memory. No clock is read. A node that loses its epoch is set right by its own record coming back newer through the replication: it passes that order and signs past it ([lookup.md](lookup.md)).
- **`Timed`**, over a `Clock`. The epoch is the clock's reading in microseconds, never below a floor fixed in the source — 2026-12-01 00:00 UTC —, so a board that boots at 1970 never signs below it; the count orders the records signed within one reading. While the node runs, its orders never go back, whatever the clock does; across a restart with a clock behind, its own record coming back newer sets it right, as with `Timeless`. `SystemClock` reads the system's time.

🧱 **Why a trait.** A node with no clock — a microcontroller, a board with no real-time clock — must order its records as well as a server (constitution, Principle XV), and a clock read in pure logic would tie the library to an operating system. The ordering sits behind an interface the application fills, so the table holds no clock and no counter of its own. Revocation lists carry the same two numbers, compared the same way ([access.md](access.md)).

🧯 **Running out.** An ordering that has no greater order left gives none: the node then signs nothing, keeps offering its last record, and the members' subscription is told why.
