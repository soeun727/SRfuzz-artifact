/*
 * SRfuzz artifact - OD-SAF baseline (on-device, state-agnostic random fuzzing).
 * Executes random inputs without a crash history and reports crash detection
 * per input percentage. Writes fuzzing_random_results_v2.txt.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_INPUT_LENGTH 300
#define MAX_LINE_LENGTH 1024
#define MAX_UNIQUE_CRASHES 8
#define TOTAL_INPUTS 40		// total number of fuzzing inputs
#define SIMULATION_ROUNDS 10	// simulation count

const char *crash_type_names[MAX_UNIQUE_CRASHES] = {
    "heap-buffer-overflow", "double-free", "use-after-free",
    "stack-overflow", "memory-leak", "heap-exhaustion",
    "stack-exhaustion", "integer-overflow"
};

typedef struct {
    int unique_crashes;
    int total_crashes;
    int crash_counts[MAX_UNIQUE_CRASHES];
    double first_detection_times[MAX_UNIQUE_CRASHES];
} FuzzingResult;

// first-detection times per simulation round
double detection_times[SIMULATION_ROUNDS][MAX_UNIQUE_CRASHES];

void record_crash_cause(FuzzingResult *result, const char *crash_cause, double current_time) {
    for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
        if (strcmp(crash_cause, crash_type_names[i]) == 0) {
            if (result->crash_counts[i] == 0) {
                result->first_detection_times[i] = current_time;
                result->crash_counts[i] = 1;
                result->unique_crashes++;
            } else {
                result->crash_counts[i]++;
            }
            result->total_crashes++;
            break;
        }
    }
}

void process_input(FuzzingResult *result, const char *input_data, double *elapsed_time) {
    sleep(1);
    *elapsed_time += 1.0;

    int input_length = strlen(input_data);
    char crash_cause[256] = "none";
    int crash_occurred = 0;

    if (input_length > 55) {
        crash_occurred = 1;
        strcpy(crash_cause, "heap-buffer-overflow");
    }
    if (input_length > 60) {
        crash_occurred = 1;
        strcpy(crash_cause, "double-free");
    }
    if (input_length > 65) {
        crash_occurred = 1;
        strcpy(crash_cause, "use-after-free");
    }
    if (input_length > 70) {
        crash_occurred = 1;
        strcpy(crash_cause, "stack-overflow");
    }
    if (input_length > 75) {
        crash_occurred = 1;
        strcpy(crash_cause, "memory-leak");
    }
    if (input_length > 80) {
        crash_occurred = 1;
        strcpy(crash_cause, "heap-exhaustion");
    }
    if (input_length > 85) {
        crash_occurred = 1;
        strcpy(crash_cause, "stack-exhaustion");
    }
    if (input_length > 90) {
        crash_occurred = 1;
        strcpy(crash_cause, "integer-overflow");
    }

    if (crash_occurred) {
        record_crash_cause(result, crash_cause, *elapsed_time);
    }
}

void generate_random_input(char *input, int *length) {
    *length = rand() % 100 + 1;
    static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < *length; i++) {
        input[i] = charset[rand() % (sizeof(charset) - 1)];
    }
    input[*length] = '\0';
}

void calculate_average_detection_times(double avg_detection_times[MAX_UNIQUE_CRASHES]) {
    for (int crash = 0; crash < MAX_UNIQUE_CRASHES; crash++) {
        double total_time = 0;
        int valid_counts = 0;
        for (int round = 0; round < SIMULATION_ROUNDS; round++) {
            if (detection_times[round][crash] > 0) {
                total_time += detection_times[round][crash];
                valid_counts++;
            }
        }
        avg_detection_times[crash] = valid_counts > 0 ? total_time / valid_counts : 0;
    }
}

void save_results_to_file(FuzzingResult *results, double avg_detection_times[MAX_UNIQUE_CRASHES]) {
    FILE *file = fopen("fuzzing_random_results_v2.txt", "w");
    if (!file) {
        perror("Failed to save results");
        return;
    }

    fprintf(file, "=== Fuzzing Results by Input Percentage ===\n");
    for (int i = 0; i < 10; i++) {
        double unique_crash_rate = (results[i].unique_crashes / (double)MAX_UNIQUE_CRASHES) * 100.0;
        fprintf(file, "Input Percentage: %d%%\n", (i + 1) * 10);
        fprintf(file, "  Unique Crash Rate: %.2f%%\n", unique_crash_rate);
        fprintf(file, "  Total Crashes Detected: %d\n", results[i].total_crashes);
        fprintf(file, "\n");
    }

    fprintf(file, "=== Fuzzing Time by Unique Crash Detection Rate ===\n");
    for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
        if (avg_detection_times[i] > 0) {
            fprintf(file, "Unique Crashes Detected: %d/%d (%.1f%%) - Fuzzing Time: %.2f seconds\n",
                    i + 1, MAX_UNIQUE_CRASHES, ((i + 1) / (double)MAX_UNIQUE_CRASHES) * 100.0,
                    avg_detection_times[i]);
        }
    }

    fclose(file);
}

void run_fuzzing_for_percentage(FuzzingResult *result, int inputs_to_process, int round) {
    double elapsed_time = 0.0;

    // process random inputs
    for (int i = 0; i < inputs_to_process; i++) {
        char random_input[MAX_INPUT_LENGTH];
        int input_length;
        generate_random_input(random_input, &input_length);
        process_input(result, random_input, &elapsed_time);
    }

    // store detection times for this round
    for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
        detection_times[round][i] = result->first_detection_times[i];
    }
}

int main() {
    srand(time(NULL));
    FuzzingResult avg_results[10] = {0};
    double avg_detection_times[MAX_UNIQUE_CRASHES] = {0};

    // initialize detection-time array
    memset(detection_times, 0, sizeof(detection_times));

    for (int round = 0; round < SIMULATION_ROUNDS; round++) {
        printf("Starting simulation round %d/%d\n", round + 1, SIMULATION_ROUNDS);
        
        for (int i = 0; i < 10; i++) {
            int inputs_to_process = (TOTAL_INPUTS * (i + 1)) / 10;
            FuzzingResult round_result = {0};
            
            run_fuzzing_for_percentage(&round_result, inputs_to_process, round);

            avg_results[i].unique_crashes += round_result.unique_crashes;
            avg_results[i].total_crashes += round_result.total_crashes;
            for (int j = 0; j < MAX_UNIQUE_CRASHES; j++) {
                avg_results[i].crash_counts[j] += round_result.crash_counts[j];
            }
        }
    }

    for (int i = 0; i < 10; i++) {
        avg_results[i].unique_crashes /= SIMULATION_ROUNDS;
        avg_results[i].total_crashes /= SIMULATION_ROUNDS;
        for (int j = 0; j < MAX_UNIQUE_CRASHES; j++) {
            avg_results[i].crash_counts[j] /= SIMULATION_ROUNDS;
        }
    }

    calculate_average_detection_times(avg_detection_times);
    save_results_to_file(avg_results, avg_detection_times);
    printf("Results saved to fuzzing_random_results.txt\n");

    return 0;
}
