# SRfuzz Artifact

This repository contains the simulation code used to evaluate SRfuzz, a surrogate fuzzing technique for Wi-Fi drivers and firmware, together with the on-device state-agnostic baseline (OD-SAF) and the Firmgoat harness.

The evaluation is simulation-based. Crash outcomes are determined by a synthetic oracle covering eight vulnerability classes (heap buffer overflow, double free, use-after-free, stack overflow, memory leak, heap exhaustion, stack exhaustion, and integer overflow). No crafted frames are transmitted over the air.

## Structure

```
target/target_system.c        Target-side log generator (random fuzzing, crash logs)
surrogate/surrogate_system.c  SRfuzz surrogate fuzzing simulation (N surrogate threads)
baseline/od_saf.c             OD-SAF baseline (random inputs, no crash history)
firmgoat/firmgoat_harness.c   Firmgoat harness (mocked RTL8812AU SDIO I/O path + synthetic input processor)
scripts/run_surrogate.sh      Batch script that runs the surrogate simulation over many target logs
Makefile
```

## Requirements

- Linux (tested on Ubuntu and Raspberry Pi OS)
- gcc and POSIX threads (`-lpthread`)
- bash and GNU grep (for `scripts/run_surrogate.sh`)

## Build

```
make
```

## Running

All programs write their output files to the current working directory, so run them from a separate working folder.

### 1. Generate target logs

```
mkdir work && cd work
../target/target_system
```

This runs `NUM_RUNS` (default 1000) runs of 60 s each, one input per second, and writes `fuzzing_log_run_<i>.txt` and `fuzzing_summary.txt`. With the default settings this takes about 1000 minutes; reduce `NUM_RUNS` in `target/target_system.c` for a shorter run.

### 2. Run the SRfuzz surrogate simulation

```
../surrogate/surrogate_system <num_surrogates> <fuzzing_log> <total_test_cases>
```

Example with three surrogates and 90 test cases (30 per surrogate):

```
rm -f surrogate_result.txt
../surrogate/surrogate_system 3 fuzzing_log_run_1.txt 90
```

Crash-inducing inputs from the target log are distributed across the surrogates and executed first; the remaining test cases are random inputs. Each surrogate executes one input per second. Results:

- `surrogate_result.txt`: one line per executed input (surrogate, input, crash cause, elapsed time, source)
- `summary.txt`: unique crashes, total crashes, and fuzzing time at each 10% of the test cases, plus the first detection time of each crash cause

### 3. Run the OD-SAF baseline

```
../baseline/od_saf
```

Writes `fuzzing_random_results_v2.txt` with the unique crash rate and total crashes for each input percentage (10%–100%).

### 4. Firmgoat harness

```
../firmgoat/firmgoat_harness <input_file>
```

Exercises the mocked scanning, association, and communication routines and then passes the input file to the synthetic input processor. Note that some inputs intentionally trigger unbounded recursion or repeated allocation (stack and heap exhaustion), so run it in a disposable environment.

## Experiment settings

| Setting | Value |
|---|---|
| Random input | Alphanumeric string, length 1–100 |
| Execution time per input | 1 s |
| Target log | 60 s random fuzzing run per log |
| Test cases per surrogate | Slightly above the average number of crash-inducing inputs per target log (about 26), e.g., 30 |
| N surrogates (simulation) | Modeled by scaling the number of test cases by N (e.g., N = 3 with 90 test cases) |
| N surrogates (Raspberry Pi) | One physical device per surrogate |

## Known limitations

These behaviors are kept as they were when the results in the paper were produced.

- `surrogate_system` opens `surrogate_result.txt` in append mode and builds the summary from the beginning of that file. Delete `surrogate_result.txt` before each run; otherwise the summary reflects earlier runs.
- `scripts/run_surrogate.sh` extracts values from the standard output of `surrogate_system`, but `surrogate_system` writes its summary to `summary.txt` instead of standard output. The averages written by the script are therefore not valid; aggregate the per-run `summary.txt` files instead.
- `target_system` classifies integer overflow for inputs longer than 95 characters, whereas `surrogate_system` and `od_saf` use 90.
- In `od_saf`, the "Fuzzing Time by Unique Crash Detection Rate" section reports the average first-detection time of each crash class, not the time to reach k of 8 unique crashes.
- Round averages in `od_saf` use integer division.
