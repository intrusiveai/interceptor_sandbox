CREATE TABLE orders(id text PRIMARY KEY, status text NOT NULL);
GRANT SELECT ON orders TO orders_app;
