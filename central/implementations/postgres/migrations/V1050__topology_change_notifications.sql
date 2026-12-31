-- The cells sync that edges ask for (`GET /edge/sync/cells`) is answered from the registry every replica of central keeps in memory, as the
-- cells sync of the cells is, so that it reads no database. What it tells is more than the cells: the partitions, the regions, the region of
-- each edge and the retired cells. A change to any of them is announced as the change of the cells (`notify_cell_change` of V1041), and every
-- replica reloads the registry.
CREATE TRIGGER partitions_notify
AFTER INSERT OR UPDATE OR DELETE ON partitions
FOR EACH STATEMENT EXECUTE FUNCTION notify_cell_change();

CREATE TRIGGER regions_notify
AFTER INSERT OR UPDATE OR DELETE ON regions
FOR EACH STATEMENT EXECUTE FUNCTION notify_cell_change();

CREATE TRIGGER retired_cells_notify
AFTER INSERT OR UPDATE OR DELETE ON retired_cells
FOR EACH STATEMENT EXECUTE FUNCTION notify_cell_change();

-- Only the region of an edge: the other columns of an edge change often (and are announced as `edge_change`), and say nothing of the cells.
CREATE TRIGGER edges_region_notify
AFTER INSERT OR DELETE OR UPDATE OF region_id ON edges
FOR EACH STATEMENT EXECUTE FUNCTION notify_cell_change();
