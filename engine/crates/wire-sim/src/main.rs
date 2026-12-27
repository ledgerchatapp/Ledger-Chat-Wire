//! With the feature `postgres` and `WIRE_DATABASE_URL`, each seed runs on its own schema of a real PostgreSQL.
//!
//! `wire-sim [first seed] [how many] [steps]`: stops at the first seed that breaks a law, and says which.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use wire_sim::Counts;

#[cfg(not(feature = "postgres"))]
use wire_sim::run;

#[cfg(feature = "postgres")]
fn run(seed: u64, steps: usize) -> Result<Counts, String> {
    let url = std::env::var("WIRE_DATABASE_URL").map_err(|_| "WIRE_DATABASE_URL is not set")?;
    let schema = format!("sim_{}_{seed}", std::process::id());
    let mut c = postgres::Client::connect(&url, postgres::NoTls).map_err(|e| e.to_string())?;
    c.batch_execute(&format!("CREATE SCHEMA {schema}")).map_err(|e| e.to_string())?;
    let mut db =
        wire_server::pg::connect(&format!("{url} options='-c search_path={schema}'")).map_err(|e| format!("{e:?}"))?;
    // The simulated clock goes on for a few years.
    db.batch_execute("CREATE TABLE entry_all PARTITION OF entry DEFAULT").map_err(|e| e.to_string())?;
    let done = wire_sim::run_on(seed, steps, wire_sim::Store::Pg(Box::new(db)));
    c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).map_err(|e| e.to_string())?;
    done
}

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
