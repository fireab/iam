package db

import "github.com/prometheus/client_golang/prometheus"

// Collectors returns gauges for the connection pool (docs/11-operations.md
// §6: DB pool stats).
func (p *Pool) Collectors() []prometheus.Collector {
	gauge := func(name, help string, value func() float64) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, value)
	}
	return []prometheus.Collector{
		gauge("iam_db_pool_connections_total", "Open connections in the PostgreSQL pool.",
			func() float64 { return float64(p.Stats().TotalConns()) }),
		gauge("iam_db_pool_connections_acquired", "Pool connections currently in use.",
			func() float64 { return float64(p.Stats().AcquiredConns()) }),
		gauge("iam_db_pool_connections_idle", "Idle pool connections.",
			func() float64 { return float64(p.Stats().IdleConns()) }),
		gauge("iam_db_pool_connections_max", "Maximum pool size.",
			func() float64 { return float64(p.Stats().MaxConns()) }),
	}
}
