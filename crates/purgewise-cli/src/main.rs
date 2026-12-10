//! `purgewise` command-line interface. Placeholder for M0.

fn main() {
    println!(
        "purgewise {} ({}) - nothing to do yet",
        purgewise_engine::VERSION,
        purgewise_platform::current_os()
            .map_or("unsupported OS".to_string(), |os| format!("{os:?}"))
    );
}
