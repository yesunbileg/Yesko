INSERT INTO processes(id,job_id,pid,pgid,create_time,updated)
SELECT 'p'||lower(hex(randomblob(8))), j.id, j.pid, j.pgid, j.create_time,
       (julianday('now')-2440587.5)*86400.0
FROM jobs j WHERE j.pid IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM processes p WHERE p.job_id IS j.id AND p.pid IS j.pid
        AND p.pgid IS j.pgid AND p.create_time IS j.create_time
);
