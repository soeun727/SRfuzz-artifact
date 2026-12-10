/*
 * SRfuzz artifact - surrogate fuzzing simulation.
 * Usage: ./surrogate_system <num_surrogates> <fuzzing_log> <total_test_cases>
 * Crash-inducing inputs from the target log are distributed across N surrogate
 * threads and executed first; the remaining test cases are random inputs.
 * Writes surrogate_result.txt (per input) and summary.txt (10% checkpoints).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#define MAX_INPUT_LENGTH 300
#define MAX_LINE_LENGTH 1024
#define MAX_UNIQUE_CRASHES 8

const char *crash_type_names[MAX_UNIQUE_CRASHES] = {
    "heap-buffer-overflow", "double-free", "use-after-free",
    "stack-overflow", "memory-leak", "heap-exhaustion",
    "stack-exhaustion", "integer-overflow"
};

typedef struct {
    int id;
    int processed_inputs;
    int processed_random_inputs;
    int num_random_inputs;
    int num_file_inputs;
    char **file_inputs;
    int crash_counts[MAX_UNIQUE_CRASHES];
    int unique_crashes;
    int total_crashes;
    long fuzzing_time;
    time_t start_time;
} SurrogateSystem;

int total_inputs = 0;
int total_crashes = 0;
int total_test_cases = 0;
time_t global_start_time;
pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

void record_crash_cause(SurrogateSystem *system, const char *crash_cause);
void process_input(SurrogateSystem *system, const char *input_data, int is_random, long *last_elapsed_time);
void generate_summary_from_results(SurrogateSystem systems[], int num_surrogates, int total_test_cases);
void *surrogate_thread_function(void *arg);
void generate_random_input(char *input, int *length);
void distribute_file_inputs(SurrogateSystem systems[], int num_surrogates, const char *log_file, int *total_file_inputs, int total_test_cases);

// Record the cause of a crash
void record_crash_cause(SurrogateSystem *system, const char *crash_cause) {
    for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
        if (strcmp(crash_cause, crash_type_names[i]) == 0 && system->crash_counts[i] == 0) {
            system->crash_counts[i] = 1;
            system->unique_crashes++;
            break;
        }
    }

    if (system->unique_crashes > MAX_UNIQUE_CRASHES) {
        system->unique_crashes = MAX_UNIQUE_CRASHES;
    }
}

// Process a single input
void process_input(SurrogateSystem *system, const char *input_data, int is_random, long *last_elapsed_time) {
    time_t current_time = time(NULL);
    long elapsed_since_start = current_time - system->start_time;
    *last_elapsed_time = elapsed_since_start;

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

    FILE *result_file = fopen("surrogate_result.txt", "a");
    if (result_file) {
        pthread_mutex_lock(&mutex);
        if (crash_occurred) {
            record_crash_cause(system, crash_cause);
            fprintf(result_file, "Surrogate %d - Input: %s, Crash Cause: %s, Time Elapsed: %lds, Source: %s\n",
                    system->id, input_data, crash_cause, elapsed_since_start, is_random ? "Random" : "File Input");
            system->total_crashes++;
            total_crashes++;
        } else {
            fprintf(result_file, "Surrogate %d - Input: %s, No Crash Detected, Time Elapsed: %lds, Source: %s\n",
                    system->id, input_data, elapsed_since_start, is_random ? "Random" : "File Input");
        }
        total_inputs++;
        pthread_mutex_unlock(&mutex);
        fclose(result_file);
    }

    if (is_random) {
        system->processed_random_inputs++;
    } else {
        system->processed_inputs++;
    }
}

// Generate the summary file
void generate_summary_from_results(SurrogateSystem systems[], int num_surrogates, int total_test_cases) {
    FILE *summary_file = fopen("summary.txt", "w");

    if (!summary_file) {
        perror("Failed to open summary file");
        return;
    }

    int checkpoint_interval = total_test_cases / 10;
    int next_checkpoint = checkpoint_interval;

    int total_crashes = 0;
    int current_testcase = 0;
    long last_elapsed_time = 0;

    int unique_crash_flags[MAX_UNIQUE_CRASHES] = {0};
    int unique_crash_count = 0;

    int crash_type_totals[MAX_UNIQUE_CRASHES] = {0};
    long first_detected_time[MAX_UNIQUE_CRASHES] = {0};

    FILE *result_file = fopen("surrogate_result.txt", "r");
    if (!result_file) {
        perror("Failed to open result file");
        fclose(summary_file);
        return;
    }

    char line[MAX_LINE_LENGTH];
    while (fgets(line, sizeof(line), result_file)) {
        current_testcase++;

        if (strstr(line, "Crash Cause:")) {
            total_crashes++;

            for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
                if (strstr(line, crash_type_names[i])) {
                    crash_type_totals[i]++;
                    if (unique_crash_flags[i] == 0) {
                        unique_crash_flags[i] = 1;
                        unique_crash_count++;
                        char *time_field = strstr(line, "Time Elapsed: ");
                        if (time_field) {
                            sscanf(time_field, "Time Elapsed: %lds", &first_detected_time[i]);
                        }
                    }
                    break;
                }
            }

            if (unique_crash_count > MAX_UNIQUE_CRASHES) {
                unique_crash_count = MAX_UNIQUE_CRASHES;
            }
        }

        char *time_field = strstr(line, "Time Elapsed: ");
        if (time_field) {
            sscanf(time_field, "Time Elapsed: %lds", &last_elapsed_time);
        }

        if (current_testcase == next_checkpoint && next_checkpoint <= total_test_cases) {
            fprintf(summary_file, "%d%% Progress:\n", (next_checkpoint / checkpoint_interval) * 10);
            fprintf(summary_file, "Unique Crashes: %d\n", unique_crash_count);
            fprintf(summary_file, "Total Crashes: %d\n", total_crashes);
            fprintf(summary_file, "Fuzzing Time: %lds\n\n", last_elapsed_time);
            next_checkpoint += checkpoint_interval;
        }
    }

    fprintf(summary_file, "Unique crash causes detected: %d\n\n", unique_crash_count);
    for (int i = 0; i < MAX_UNIQUE_CRASHES; i++) {
        if (crash_type_totals[i] > 0) {
            fprintf(summary_file, "Crash Cause: %s, Count: %d, First Detected at: %lds\n",
                    crash_type_names[i], crash_type_totals[i], first_detected_time[i]);
        }
    }

    fclose(result_file);
    fclose(summary_file);
}

// Generate a random input
void generate_random_input(char *input, int *length) {
    *length = rand() % 100 + 1;
    static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < *length; i++) {
        input[i] = charset[rand() % (sizeof(charset) - 1)];
    }
    input[*length] = '\0';
}

// Surrogate thread
void *surrogate_thread_function(void *arg) {
    SurrogateSystem *system = (SurrogateSystem *)arg;
    system->start_time = time(NULL);

    long last_elapsed_time = 0;

    if (system->file_inputs != NULL) {
        for (int i = 0; i < system->num_file_inputs; i++) {
            sleep(1);
            if (system->file_inputs[i] != NULL) {
                process_input(system, system->file_inputs[i], 0, &last_elapsed_time);
                free(system->file_inputs[i]);
                system->file_inputs[i] = NULL;
            }
        }

        free(system->file_inputs);
        system->file_inputs = NULL;
    }

    for (int i = 0; i < system->num_random_inputs; i++) {
        sleep(1);
        char random_input[MAX_INPUT_LENGTH];
        int random_length;
        generate_random_input(random_input, &random_length);
        process_input(system, random_input, 1, &last_elapsed_time);
    }

    system->fuzzing_time = last_elapsed_time;

    return NULL;
}

// Distribute crash-inducing inputs and random inputs across surrogates
void distribute_file_inputs(SurrogateSystem systems[], int num_surrogates, const char *log_file, int *total_file_inputs, int total_test_cases) {
    FILE *file = fopen(log_file, "r");
    if (!file) {
        perror("Failed to open fuzzing log");
        return;
    }

    char line[MAX_LINE_LENGTH];
    int total_lines = 0;
    char **inputs = NULL;

    while (fgets(line, sizeof(line), file)) {
        if (strstr(line, "Crash Occurred: 1")) {
            char *input_field = strstr(line, "Input: ");
            if (input_field) {
                input_field += strlen("Input: ");
                char *end = strchr(input_field, ',');
                if (end) *end = '\0';
                inputs = realloc(inputs, sizeof(char *) * (total_lines + 1));
                inputs[total_lines] = strdup(input_field);
                total_lines++;
            }
        }
    }
    fclose(file);

    *total_file_inputs = total_lines;

    int inputs_per_system = total_lines / num_surrogates;
    int remaining_inputs = total_lines % num_surrogates;

    int current_input_index = 0;
    for (int i = 0; i < num_surrogates; i++) {
        systems[i].num_file_inputs = inputs_per_system + (remaining_inputs > 0 ? 1 : 0);
        if (remaining_inputs > 0) remaining_inputs--;

        systems[i].file_inputs = malloc(systems[i].num_file_inputs * sizeof(char *));
        for (int j = 0; j < systems[i].num_file_inputs; j++) {
            systems[i].file_inputs[j] = inputs[current_input_index++];
        }
    }

    free(inputs);

    int total_random_inputs = total_test_cases - total_lines;
    int random_inputs_per_system = total_random_inputs / num_surrogates;
    int remaining_random_inputs = total_random_inputs % num_surrogates;

    for (int i = 0; i < num_surrogates; i++) {
        systems[i].num_random_inputs = random_inputs_per_system + (remaining_random_inputs > 0 ? 1 : 0);
        if (remaining_random_inputs > 0) remaining_random_inputs--;
    }
}

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <number_of_surrogates> <fuzzing_log_file> <total_test_cases>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int num_surrogates = atoi(argv[1]);
    const char *log_file = argv[2];
    total_test_cases = atoi(argv[3]);

    srand(time(NULL));
    global_start_time = time(NULL);

    SurrogateSystem systems[num_surrogates];
    for (int i = 0; i < num_surrogates; i++) {
        systems[i].id = i + 1;
        systems[i].processed_inputs = 0;
        systems[i].processed_random_inputs = 0;
        systems[i].num_file_inputs = 0;
        systems[i].num_random_inputs = 0;
        systems[i].file_inputs = NULL;
        memset(systems[i].crash_counts, 0, sizeof(systems[i].crash_counts));
        systems[i].unique_crashes = 0;
        systems[i].total_crashes = 0;
        systems[i].fuzzing_time = 0;
        systems[i].start_time = 0;
    }

    int total_file_inputs = 0;
    distribute_file_inputs(systems, num_surrogates, log_file, &total_file_inputs, total_test_cases);

    pthread_t threads[num_surrogates];
    for (int i = 0; i < num_surrogates; i++) {
        if (pthread_create(&threads[i], NULL, surrogate_thread_function, (void *)&systems[i]) != 0) {
            perror("Failed to create thread");
            exit(EXIT_FAILURE);
        }
    }

    for (int i = 0; i < num_surrogates; i++) {
        pthread_join(threads[i], NULL);
    }

    // generate the summary file
    generate_summary_from_results(systems, num_surrogates, total_test_cases);

    return 0;
}
