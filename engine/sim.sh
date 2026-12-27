cargo build --release -q -p wire-sim 2>&1 | grep -E "^error" -A12 | head -50; timeout ${T:-280} ./target/release/wire-sim $1 $2 $3 2>&1 | cut -c1-900 | tail -${N:-14}
