# dx-core

The library to write a worker of Turbo's mode [dx](../README.md). It has the protocol and its loop, and two abstractions:

- an **engine** (`Engine`) runs the script of a request: a language;
- a **capability** (`Capability`) is an access that a script may get (a database, files of the site), if Turbo grants it. Turbo grants none yet.

They only share `Value`, so each engine works with every capability.

## Writing a worker for a language

```rust
use dx_core::{Capabilities, Engine, Granted, Request, Response};

struct MyEngine;

impl Engine for MyEngine {
    fn handle(&mut self, request: &Request, granted: &Granted, response: &mut Response) -> Result<(), String> {
        // request.get("SCRIPT_FILENAME"), request.body(), request.headers(), request.deadline()
        // granted.list(): what this request may expose to its script; granted.call(name, function, args)
        response.status = 200;
        response.headers.push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
        response.body = b"hello".to_vec();
        Ok(())
    }
}

fn main() {
    dx_core::run(MyEngine, Capabilities::none())
}
```

The loop reads each request, calls `handle` and writes the answer. An error of `handle` is a 500 for the client, and its text goes to the log. `run` takes bodies of up to 64 MiB and answers 413 beyond; `run_with` takes other `Limits`.

An engine must follow the [rules of a worker](../README.md#the-protocol-dx-3), stop at `request.deadline()`, so that Turbo doesn't have to kill it, and expose to the script only what is in `granted`. The model is [`dx-lua/src/engine.rs`](../dx-lua/src/engine.rs).

## Writing a capability

```rust
use dx_core::{CapError, Call, Capability, Value};

struct Clock;

impl Capability for Clock {
    fn name(&self) -> &'static str {
        "clock" // In Lua: turbox.clock.now()
    }

    fn functions(&self) -> &'static [&'static str] {
        &["now"]
    }

    fn call(&mut self, function: usize, call: &Call, args: &[Value]) -> Result<Value, CapError> {
        match function {
            0 if args.is_empty() => Ok(Value::Int(1_700_000_000)),
            0 => Err(CapError::Arguments("now() takes nothing".into())),
            _ => unreachable!("an index of functions()"),
        }
    }
}
```

The worker offers it with `Capabilities::none().with(Clock)`. A capability must:

- keep to its request: `call.document_root()` is the only folder that it may use, and `call.check_time()` says whether the time is over;
- forget everything of it in `end_request`, which always runs;
- fail with `CapError`, never panic, and distrust its arguments, which come from the script.

## The helpers

`dx_core::util` has functions to decode and escape: `url_decode`, `path_decode`, `parse_query`, `parse_cookies`, `parse_multipart`, `html_escape`, `json_escape` and those that write to the log.
