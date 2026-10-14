// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Headless robust-scheduling mode: invoked by the OS timer installed
    // from Monitoring → "Install background scheduling". Runs due scans
    // without opening a window, then exits. See scheduler_svc.
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "schedule-once") {
        let launched = tauri::async_runtime::block_on(async {
            match theodolite_lib::scheduler_svc::run_schedule_once().await {
                Ok(n) => {
                    eprintln!("theodolite schedule-once: launched {n} scan(s)");
                    n
                }
                Err(e) => {
                    eprintln!("theodolite schedule-once failed: {e}");
                    1
                }
            }
        });
        std::process::exit(if launched == usize::MAX { 1 } else { 0 });
    }
    theodolite_lib::run()
}
