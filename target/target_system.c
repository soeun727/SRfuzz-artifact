/*
 * SRfuzz artifact - target-side log generator.
 * Runs random fuzzing on the simulated target (one input per second, 60 s per run)
 * and writes fuzzing_log_run_<i>.txt with each input and its crash outcome.
 * These logs form the historical crash pool used by the surrogates.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>

#define INTERVAL 60  // period (s)
#define TOTAL_SIMULATION_TIME 60  // duration of one simulation run (s)
#define MAX_INPUT_LENGTH 300
#define INITIAL_HISTORY_SIZE 100  // initial history size
#define INPUT_GENERATION_INTERVAL 1  // input generation interval (s)
#define MAX_CRASH_CAUSES 8  // maximum number of unique crash causes
#define LOADING_BAR_WIDTH 50  // progress bar width
#define NUM_RUNS 1000 // number of runs

int total_inputs = 0;
int total_crashes = 0;  // total number of crashes
time_t start_time;

// crash counts recorded at 10% progress intervals
int total_crashes_at_intervals[10] = {0};

typedef struct {
    char input[MAX_INPUT_LENGTH];
    int crash_occurred;
    char crash_location[256];
    char crash_function[256];
    char crash_cause[256];
} HistoryEntry;

typedef struct {
    char cause[256];
    int count;
} CrashCause;

HistoryEntry *history = NULL;
int history_count = 0;
int history_size = INITIAL_HISTORY_SIZE;
CrashCause crash_causes[MAX_CRASH_CAUSES];
int unique_crash_cause_count = 0;

void record_crash_cause(const char *crash_cause) {
    for (int i = 0; i < unique_crash_cause_count; i++) {
        if (strcmp(crash_causes[i].cause, crash_cause) == 0) {
            crash_causes[i].count++;
            total_crashes++;  // increment total crash count
            return;
        }
    }
    if (unique_crash_cause_count < MAX_CRASH_CAUSES) {
        strcpy(crash_causes[unique_crash_cause_count].cause, crash_cause);
        crash_causes[unique_crash_cause_count].count = 1;
        unique_crash_cause_count++;
        total_crashes++;  // increment total crash count for a new crash cause
    }
}

void generate_input(char *input, int *length) {
    *length = rand() % 100 + 1;
    static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < *length; i++) {
        input[i] = charset[rand() % (sizeof(charset) - 1)];
    }
    input[*length] = '\0';
}

void process_input(const char *input_data) {
    int input_length = strlen(input_data);
    int crash_occurred = 0;
    char crash_location[256] = "none";
    char crash_function[256] = "none";
    char crash_cause[256] = "none";

    if (input_length > 55) {
        crash_occurred = 1;
        strcpy(crash_location, "255");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "heap-buffer-overflow");
    }
    if (input_length > 60) {
        crash_occurred = 1;
        strcpy(crash_location, "258");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "double-free");
    }
    if (input_length > 65) {
        crash_occurred = 1;
        strcpy(crash_location, "263");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "use-after-free");
    }
    if (input_length > 70) {
        crash_occurred = 1;
        strcpy(crash_location, "304");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "stack-overflow");
    }
    if (input_length > 75) {
        crash_occurred = 1;
        strcpy(crash_location, "320");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "memory-leak");
    }
    if (input_length > 80) {
        crash_occurred = 1;
        strcpy(crash_location, "330");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "heap-exhaustion");
    }
    if (input_length > 85) {
        crash_occurred = 1;
        strcpy(crash_location, "340");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "stack-exhaustion");
    }
    if (input_length > 95) {
        crash_occurred = 1;
        strcpy(crash_location, "350");
        strcpy(crash_function, "ProcessImage");
        strcpy(crash_cause, "integer-overflow");
    }

    if (crash_occurred) {
        record_crash_cause(crash_cause);
    }

    // record total crash count at 10% progress intervals
    int progress_percentage = (time(NULL) - start_time) * 100 / TOTAL_SIMULATION_TIME;
    if (progress_percentage % 10 == 0 && progress_percentage / 10 < 10) {
        total_crashes_at_intervals[progress_percentage / 10] = total_crashes;
    }

    if (history == NULL) {
        history = malloc(history_size * sizeof(HistoryEntry));
        if (history == NULL) {
            perror("Failed to allocate memory for history");
            exit(1);
        }
    }

    if (history_count >= history_size) {
        history_size += INITIAL_HISTORY_SIZE;
        history = realloc(history, history_size * sizeof(HistoryEntry));
        if (history == NULL) {
            perror("Failed to allocate memory for history");
            exit(1);
        }
    }

    HistoryEntry entry;
    strcpy(entry.input, input_data);
    entry.crash_occurred = crash_occurred;
    strcpy(entry.crash_location, crash_location);
    strcpy(entry.crash_function, crash_function);
    strcpy(entry.crash_cause, crash_cause);
    history[history_count++] = entry;
}

void save_history_to_log(int run_number) {
    char log_file[256];
    snprintf(log_file, sizeof(log_file), "fuzzing_log_run_%d.txt", run_number);

    FILE *file = fopen(log_file, "w");
    if (file == NULL) {
        perror("Failed to open log file");
        return;
    }

    for (int i = 0; i < history_count; i++) {
        fprintf(file, "Input: %s, Crash Occurred: %d, Crash Location: %s, Crash Function: %s, Crash Cause: %s\n",
                history[i].input, history[i].crash_occurred, history[i].crash_location, history[i].crash_function, history[i].crash_cause);
    }
    fclose(file);
}

void save_summary(int run_number) {
    FILE *summary_file = fopen("fuzzing_summary.txt", "a");
    if (summary_file == NULL) {
        perror("Failed to open summary file");
        return;
    }

    fprintf(summary_file, "Run %d:\n", run_number);
    fprintf(summary_file, "Total Inputs: %d\n", total_inputs);
    fprintf(summary_file, "Total Crashes: %d\n", total_crashes);
    fprintf(summary_file, "Unique Crash Causes: %d\n", unique_crash_cause_count);

    for (int i = 0; i < unique_crash_cause_count; i++) {
        fprintf(summary_file, "Crash Cause %d: %s, Count: %d\n", i + 1, crash_causes[i].cause, crash_causes[i].count);
    }

    // total crash counts at 10% intervals
    fprintf(summary_file, "Crash counts at 10%% intervals:\n");
    for (int i = 1; i <= 10; i++) {
        fprintf(summary_file, "%d%%: %d crashes\n", i * 10, total_crashes_at_intervals[i - 1]);
    }
    fprintf(summary_file, "------------------------\n");

    fclose(summary_file);
}

void loading_bar(int percentage) {
    int progress = (percentage * LOADING_BAR_WIDTH) / 100;
    printf("[");
    for (int i = 0; i < LOADING_BAR_WIDTH; i++) {
        if (i < progress) printf("#");
        else printf(" ");
    }
    printf("] %d%%\r", percentage);
    fflush(stdout);
}

int main() {
    srand(time(NULL));

    FILE *summary_file = fopen("fuzzing_summary.txt", "w");  // create a new file
    if (summary_file != NULL) {
        fprintf(summary_file, "Fuzzing Summary\n=================\n");
        fclose(summary_file);
    }

    for (int run = 1; run <= NUM_RUNS; run++) {
        start_time = time(NULL);
        total_inputs = 0;
        total_crashes = 0;
        history_count = 0;
        unique_crash_cause_count = 0;

        while (time(NULL) - start_time < TOTAL_SIMULATION_TIME) {
            char input[MAX_INPUT_LENGTH];
            int input_length;
            generate_input(input, &input_length);
            process_input(input);
            total_inputs++;
            int elapsed = (int)(time(NULL) - start_time);
            loading_bar((elapsed * 100) / TOTAL_SIMULATION_TIME);
            sleep(INPUT_GENERATION_INTERVAL);
        }
        printf("\n");

        save_history_to_log(run);
        save_summary(run);
    }

    free(history);
    return 0;
}
