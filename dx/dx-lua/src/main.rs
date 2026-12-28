//! dx-lua: a worker of Turbo's preprocessor mode dx that runs Lua scripts in a sandbox. See `dx-lua/README.md`.

mod engine;

/// The stack reserved for the thread that runs the scripts: string.gsub with a function that calls it again takes some
/// 116 MiB on Linux before LuaJIT's own limit. What isn't reached is never memory.
const STACK: usize = 256 << 20;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!(
            "dx-lua {} (commit {}, protocol DX 3, {})",
            env!("CARGO_PKG_VERSION"),
            env!("DX_LUA_COMMIT"),
            engine::lua_version()
        );
        return;
    }
    if std::env::args().len() > 1 {
        dx_core::util::log_line("dx-lua is started by Turbo, without arguments: \"dx>\" and the path of this program, in the preprocessors of a site");
        std::process::exit(2);
    }
    // A thread, for its stack: LuaJIT doesn't limit the calls of C that a script nests, and with that of the main
    // thread a recursion through them would end the worker instead of being a "stack overflow"
    let worker = std::thread::Builder::new().name("worker".into()).stack_size(STACK).spawn(|| {
        let config = engine::Config::default();
        // A worker whose states can't be limited doesn't start, and Turbo logs it
        if let Err(e) = engine::new_state(config.memory_limit) {
            dx_core::util::log_line(&format!("[dx-lua] {e}: it doesn't start"));
            std::process::exit(2);
        }
        // An engine doesn't go from a thread to another
        let engine = engine::LuaEngine::new(config);
        let limits = engine.limits();
        dx_core::run_with(engine, dx_core::Capabilities::none(), limits)
    });
    match worker {
        // The loop ends the process: the thread comes back only with a panic
        Ok(worker) => {
            let _ = worker.join();
            std::process::exit(1)
        }
        Err(e) => {
            dx_core::util::log_line(&format!("[dx-lua] the thread of the worker: {e}: it doesn't start"));
            std::process::exit(2)
        }
    }
}
