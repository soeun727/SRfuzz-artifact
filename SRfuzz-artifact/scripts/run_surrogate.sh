#!/bin/bash
# SRfuzz artifact - runs surrogate_system on target logs 1..1000 (N=3, 90 test cases).
# See README "Known limitations" before using the averages written by this script.

# Runs to execute (1 to 1000)
START=1
END=1000

# Initialize accumulators for summary.txt
total_unique_crashes=0
total_crashes=0
total_fuzzing_time=0
runs=0

# Write header to summary.txt
echo "Summary of surrogateSystem execution" > summary.txt
echo "=====================================" >> summary.txt
echo "" >> summary.txt

for i in $(seq $START $END); do
    INPUT_FILE="fuzzing_log_run_${i}.txt"
    
    if [ -f "$INPUT_FILE" ]; then
        echo "Running surrogateSystem for $INPUT_FILE..."
        
        # Run surrogateSystem and capture its output
        result=$(../surrogate/surrogate_system 3 "$INPUT_FILE" 90)
        
        # Extract values from the output
        unique_crashes=$(echo "$result" | grep -oP 'Unique Crashes: \K[0-9]+')
        total_crashes=$(echo "$result" | grep -oP 'Total Crashes: \K[0-9]+')
        fuzzing_time=$(echo "$result" | grep -oP 'Fuzzing Time: \K[0-9]+')
        
        # Accumulate extracted values
        total_unique_crashes=$((total_unique_crashes + unique_crashes))
        total_crashes=$((total_crashes + total_crashes))
        total_fuzzing_time=$((total_fuzzing_time + fuzzing_time))
        runs=$((runs + 1))
        
        # Compute running averages
        avg_unique_crashes=$((total_unique_crashes / runs))
        avg_total_crashes=$((total_crashes / runs))
        avg_fuzzing_time=$((total_fuzzing_time / runs))
        
        # Append run results and averages to summary.txt
        echo "Run $i:" >> summary.txt
        echo "Progress: $((i * 100 / END))%" >> summary.txt
        echo "Unique Crashes: $avg_unique_crashes" >> summary.txt
        echo "Total Crashes: $avg_total_crashes" >> summary.txt
        echo "Fuzzing Time: ${avg_fuzzing_time}s" >> summary.txt
        echo "----------------------------------------" >> summary.txt
    else
        echo "Error: $INPUT_FILE not found. Skipping..."
    fi
done

echo "All tasks completed. Results saved to summary.txt"

