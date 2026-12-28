//! The program itself, as Turbo runs it, for what depends on the process.

use dx_core::{read_response, write_request, Response, GREETING};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

/// A worker and the folder of a site, with its scripts.
struct Worker {
    child: Child,
    input: ChildStdin,
    answers: Receiver<std::io::Result<(u64, Response)>>,
    root: PathBuf,
    id: u64,
}

impl Worker {
    fn start(scripts: &[(&str, &str)]) -> Worker {
        let root = std::env::temp_dir().join(format!("dx-lua-worker-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for (name, code) in scripts {
            std::fs::write(root.join(name), code).unwrap();
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_dx-lua"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        // In a thread, so that a worker that doesn't answer fails the test
        let (sender, answers) = channel();
        std::thread::spawn(move || {
            let mut greeting = [0u8; 4];
            if let Err(e) = output.read_exact(&mut greeting) {
                let _ = sender.send(Err(e));
                return;
            }
            assert_eq!(greeting, GREETING);
            loop {
                let answer = read_response(&mut output);
                let ended = answer.is_err();
                if sender.send(answer).is_err() || ended {
                    return;
                }
            }
        });
        Worker { child, input, answers, root, id: 0x1234_5678_9abc_def0 }
    }

    /// The answer to a request of a script; an error if the worker ends, or writes something else.
    fn request(&mut self, script: &str) -> Result<Response, String> {
        let root = self.root.to_string_lossy().replace('\\', "/");
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = [
            ("REQUEST_METHOD", "GET".to_string()),
            ("REQUEST_URI", format!("/{script}")),
            ("SCRIPT_NAME", format!("/{script}")),
            ("SCRIPT_FILENAME", format!("{root}/{script}")),
            ("DOCUMENT_ROOT", root),
            ("QUERY_STRING", String::new()),
            ("HTTP_HOST", "example.test".to_string()),
            ("SERVER_NAME", "example.test".to_string()),
            ("REMOTE_ADDR", "192.0.2.1".to_string()),
            ("DX_TIMEOUT_MS", "60000".to_string()),
        ]
        .into_iter()
        .map(|(name, value)| (name.as_bytes().to_vec(), value.into_bytes()))
        .collect();
        self.id += 1;
        write_request(&mut self.input, self.id, &pairs, b"").map_err(|e| format!("the request: {e}"))?;
        let answer = self.answers.recv_timeout(Duration::from_secs(120)).map_err(|e| format!("no answer: {e}"))?;
        let (id, response) = answer.map_err(|e| format!("the answer: {e}"))?;
        if id != self.id {
            return Err(format!("the answer of the request {id}, not of {}", self.id));
        }
        Ok(response)
    }

    fn body(&mut self, script: &str) -> String {
        let response = self.request(script).unwrap_or_else(|e| panic!("{script}: {e}"));
        assert_eq!(response.status, 200, "{script}");
        String::from_utf8_lossy(&response.body).into_owned()
    }

    fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A script that recurses through functions of C (string.gsub, table.sort, string.format) gets LuaJIT's "stack
/// overflow", and the worker answers the next request.
#[test]
fn a_recursion_through_c_functions_is_an_error_and_the_worker_goes_on() {
    let mut worker = Worker::start(&[
        (
            "gsub.lua",
            r#"local depth = 0
            local function f()
              depth = depth + 1
              if depth >= 20000 then return "y" end
              return (string.gsub("x", "x", f))
            end
            local ok, e = pcall(f)
            return depth .. " " .. tostring(ok) .. " " .. tostring(e)"#,
        ),
        (
            "sort.lua",
            r#"local function cmp(a, b) table.sort({ 1, 2, 3 }, cmp) return a < b end
            local ok, e = pcall(table.sort, { 1, 2, 3 }, cmp)
            return tostring(ok) .. " " .. tostring(e)"#,
        ),
        (
            "format.lua",
            r#"local mt = {}
            mt.__tostring = function(t) return string.format("%s", t) end
            local ok, e = pcall(string.format, "%s", setmetatable({}, mt))
            return tostring(ok) .. " " .. tostring(e)"#,
        ),
        ("uncaught.lua", r#"local function f() return (string.gsub("x", "x", f)) end return f()"#),
        // As a tail call it reaches the most levels, some 13 000, and takes the most stack
        (
            "tail.lua",
            r#"local depth = 0
            local function f()
              depth = depth + 1
              if depth >= 20000 then return "y" end
              return string.gsub("x", "x", f)
            end
            local ok, e = pcall(f)
            return depth .. " " .. tostring(ok) .. " " .. tostring(e)"#,
        ),
        ("uncaught-tail.lua", r#"local g = string.gsub local f f = function() return g("x", "x", f) end return f()"#),
        ("alive.lua", r#"return "alive""#),
    ]);
    assert_eq!(worker.body("alive.lua"), "alive");
    for script in ["gsub.lua", "tail.lua", "sort.lua", "format.lua"] {
        let body = worker.body(script);
        assert!(body.contains("false") && body.contains("stack overflow"), "{script}: {body}");
        assert_eq!(worker.body("alive.lua"), "alive", "the same worker, after {script}");
    }
    for script in ["uncaught.lua", "uncaught-tail.lua"] {
        assert_eq!(worker.request(script), Ok(Response::empty(500)), "{script}: an error as any other");
        assert_eq!(worker.body("alive.lua"), "alive", "the same worker, after an error that nothing caught ({script})");
    }
    assert!(worker.running());
}
