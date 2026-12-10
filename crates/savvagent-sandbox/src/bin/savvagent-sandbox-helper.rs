//! The in-namespace half of `savvagent-sandbox`; started only by the sandbox's `Executor`.

fn main() {
    std::process::exit(savvagent_sandbox::helper::main());
}
