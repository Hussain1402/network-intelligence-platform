#include "functionlog.h"

#include <stdio.h>

#define PAYMENT_ERROR 4021

static int finish_execution(
    unsigned long long id,
    int success,
    int error_code,
    const char *error_message)
{
    return functionlog_exit(
        id,
        success ? FUNCTIONLOG_SUCCESS : FUNCTIONLOG_FAILED,
        error_code,
        error_message
    ) == FUNCTIONLOG_OK ? 0 : -1;
}

static int validate_customer(int order_id)
{
    unsigned long long id = 0;

    if (functionlog_enter(
            "validate_customer", "process_order", &id) != FUNCTIONLOG_OK) {
        return -1;
    }

    int valid = order_id > 0;

    if (finish_execution(
            id, valid, valid ? 0 : 4001,
            valid ? NULL : "Invalid customer or order ID") != 0) {
        return -1;
    }

    return valid ? 0 : -1;
}

static int calculate_total(int order_id, double *total)
{
    unsigned long long id = 0;

    if (functionlog_enter(
            "calculate_total", "process_order", &id) != FUNCTIONLOG_OK) {
        return -1;
    }

    int success = total != NULL && order_id > 0;

    if (success) {
        *total = order_id == 1001 ? 1499.50 : 2499.00;
    }

    if (finish_execution(
            id, success, success ? 0 : 4002,
            success ? NULL : "Order total calculation failed") != 0) {
        return -1;
    }

    return success ? 0 : -1;
}

static int process_payment(int order_id, double total)
{
    unsigned long long id = 0;

    if (functionlog_enter(
            "process_payment", "process_order", &id) != FUNCTIONLOG_OK) {
        return -1;
    }

    /* Order 1002 intentionally simulates a payment failure. */
    int success = order_id != 1002 && total > 0.0;

    if (finish_execution(
            id, success, success ? 0 : PAYMENT_ERROR,
            success ? NULL : "Payment gateway rejected the transaction") != 0) {
        return -1;
    }

    return success ? 0 : -1;
}

static int save_order(int order_id)
{
    unsigned long long id = 0;

    if (functionlog_enter(
            "save_order", "process_order", &id) != FUNCTIONLOG_OK) {
        return -1;
    }

    int success = order_id > 0;

    if (finish_execution(
            id, success, success ? 0 : 4003,
            success ? NULL : "Order persistence failed") != 0) {
        return -1;
    }

    return success ? 0 : -1;
}

static int process_order(int order_id)
{
    unsigned long long id = 0;

    if (functionlog_enter(
            "process_order", "main", &id) != FUNCTIONLOG_OK) {
        return -1;
    }

    double total = 0.0;
    int success = 0;

    if (validate_customer(order_id) == 0 &&
        calculate_total(order_id, &total) == 0 &&
        process_payment(order_id, total) == 0 &&
        save_order(order_id) == 0) {
        success = 1;
    }

    if (finish_execution(
            id, success, success ? 0 : 5001,
            success ? NULL : "Order processing failed") != 0) {
        return -1;
    }

    return success ? 0 : -1;
}

int main(void)
{
    if (functionlog_init() != FUNCTIONLOG_OK) {
        fprintf(stderr, "FunctionLog initialization failed.\n");
        return 1;
    }

    printf("Processing order 1001...\n");
    int first_result = process_order(1001);

    printf("Processing order 1002...\n");
    int second_result = process_order(1002);

    printf("\nOrder 1001: %s\n",
           first_result == 0 ? "SUCCESS" : "FAILED");

    printf("Order 1002: %s (expected payment failure)\n",
           second_result != 0 ? "FAILED" : "SUCCESS");

    FunctionLogResult csv_result =
        functionlog_export_csv("output/order_app_execution_logs.csv");

    FunctionLogResult json_result =
        functionlog_export_json("output/order_app_evidence.json");

    FunctionLogAnalytics analytics;
    FunctionLogResult analytics_result =
        functionlog_get_analytics(&analytics);

    if (analytics_result == FUNCTIONLOG_OK) {
        printf("\nFunction executions: %zu\n",
               analytics.total_executions);
        printf("Successful: %zu\n", analytics.successful_executions);
        printf("Failed: %zu\n", analytics.failed_executions);
        printf("Unique functions: %zu\n", analytics.unique_functions);
    }

    functionlog_cleanup();

    if (first_result != 0 || second_result == 0 ||
        csv_result != FUNCTIONLOG_OK ||
        json_result != FUNCTIONLOG_OK ||
        analytics_result != FUNCTIONLOG_OK) {
        fprintf(stderr, "Order application test failed.\n");
        return 1;
    }

    printf("\nIndependent application evidence exported successfully.\n");
    return 0;
}