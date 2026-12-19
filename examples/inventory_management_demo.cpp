#include "functionlog.h"

#include <iostream>
#include <stdexcept>
#include <string>

template <typename Callable>
void monitored(
    const char* function_name,
    const char* caller_name,
    Callable&& operation
) {
    unsigned long long execution_id = 0;

    FunctionLogResult enter_result =
        functionlog_enter(function_name, caller_name, &execution_id);

    if (enter_result != FUNCTIONLOG_OK) {
        throw std::runtime_error(
            std::string("Could not start logging function: ") + function_name
        );
    }

    try {
        operation();

        functionlog_exit(
            execution_id,
            FUNCTIONLOG_SUCCESS,
            0,
            nullptr
        );
    }
    catch (const std::exception& error) {
        functionlog_exit(
            execution_id,
            FUNCTIONLOG_FAILED,
            3001,
            error.what()
        );

        throw;
    }
}

void check_stock(int order_id) {
    monitored("check_stock", "process_inventory_order", [order_id]() {
        std::cout << "Checking stock for order " << order_id << "...\n";

        if (order_id == 2002) {
            throw std::runtime_error("Insufficient stock for requested item");
        }
    });
}

void reserve_stock(int order_id) {
    monitored("reserve_stock", "process_inventory_order", [order_id]() {
        std::cout << "Reserving stock for order " << order_id << "...\n";
    });
}

void update_inventory(int order_id) {
    monitored("update_inventory", "process_inventory_order", [order_id]() {
        std::cout << "Updating inventory for order " << order_id << "...\n";
    });
}

void generate_invoice(int order_id) {
    monitored("generate_invoice", "process_inventory_order", [order_id]() {
        std::cout << "Generating invoice for order " << order_id << "...\n";
    });
}

void process_inventory_order(int order_id) {
    monitored("process_inventory_order", "main", [order_id]() {
        std::cout << "\nProcessing inventory order "
                  << order_id << "...\n";

        check_stock(order_id);
        reserve_stock(order_id);
        update_inventory(order_id);
        generate_invoice(order_id);
    });
}

int main() {
    if (functionlog_init() != FUNCTIONLOG_OK) {
        std::cerr << "Failed to initialize FunctionLog.\n";
        return 1;
    }

    bool first_order_succeeded = false;
    bool second_order_failed_as_expected = false;

    try {
        process_inventory_order(2001);
        first_order_succeeded = true;
    }
    catch (const std::exception& error) {
        std::cerr << "Unexpected failure in order 2001: "
                  << error.what() << '\n';
    }

    try {
        process_inventory_order(2002);
        std::cerr << "Order 2002 unexpectedly succeeded.\n";
    }
    catch (const std::exception& error) {
        std::cout << "Order 2002 failed as expected: "
                  << error.what() << '\n';

        second_order_failed_as_expected = true;
    }

    FunctionLogResult csv_result =
        functionlog_export_csv("output/inventory_app_execution_logs.csv");

    FunctionLogResult json_result =
        functionlog_export_json("output/inventory_app_evidence.json");

    functionlog_cleanup();

    if (csv_result != FUNCTIONLOG_OK ||
        json_result != FUNCTIONLOG_OK) {
        std::cerr << "Evidence export failed.\n";
        return 1;
    }

    if (!first_order_succeeded ||
        !second_order_failed_as_expected) {
        std::cerr << "Unexpected application test result.\n";
        return 1;
    }

    std::cout << "\nC++ inventory application completed.\n";
    std::cout << "Expected success and failure scenarios verified.\n";
    std::cout << "Evidence exported successfully.\n";

    return 0;
}