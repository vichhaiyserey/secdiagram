"""Negative control for query parameterization."""


def find_customer(connection, customer_id):
    return connection.execute("SELECT name FROM customers WHERE id = ?", (customer_id,))
