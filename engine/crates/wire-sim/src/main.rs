//! `wire-sim [first seed] [how many] [steps]`: stops at the first seed that breaks a law, and says which.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use wire_sim::{run, Counts};

fn main() {
    let arg = |n: usize, d: u64| std::env::args().nth(n).and_then(|a| a.parse().ok()).unwrap_or(d);
    let (first, many, steps) = (arg(1, 1), arg(2, 200), arg(3, 600) as usize);
    let (next, stop, total) = (AtomicU64::new(first), AtomicBool::new(false), Mutex::new(Counts::default()));
    let start = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    let seed = next.fetch_add(1, Relaxed);
                    if seed >= first + many {
                        break;
                    }
                    let done = std::panic::catch_unwind(|| run(seed, steps));
                    match done {
                        Ok(Ok(c)) => *total.lock().unwrap() += c,
                        Ok(Err(e)) => {
                            stop.store(true, Relaxed);
                            println!("seed {seed}: {e}");
                        }
                        Err(_) => {
                            stop.store(true, Relaxed);
                            println!("seed {seed}: it stopped by itself");
                        }
                    }
                }
            });
        }
    });
    println!("{:?} in {:.0?}", total.lock().unwrap(), start.elapsed());
    std::process::exit(i32::from(stop.load(Relaxed)));
}
