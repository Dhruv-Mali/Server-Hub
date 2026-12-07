# ServerHub Load Test Report (1,000+ Simulated mTLS Agents)

Generated automatically by `scripts/load-test-agents.ts` on **2026-12-03T04:58:43.286Z**.

## 1. Test Scope & Harness Architecture

- **Target Pipeline**: Live Fastify HTTPS mTLS ingest listener (`registerAgentIngestRoutes`) enforcing real X.509 client certificate verification (`mTlsAgentGuard`), Zod payload schema validation (`agentIngestBatchSchema`), transaction SQL query execution, Prometheus remote-write serialization, and Redis channel publishing.
- **Database Backing Mode**: Because the host Docker service is unavailable in this environment, certificate validation and metric transaction queries used an in-process `pg.Pool` mock rather than disk-backed PostgreSQL. Latency numbers therefore capture TLS handshake, Node/Fastify HTTP, X.509 fingerprint lookup, Zod validation, and handler CPU/memory overhead cleanly without PostgreSQL disk fsync time.
- **Simulated Fleet**: **1,000** unique agents across 4 tenants, each provisioned with a distinct ECDSA P-256 private key and CA-signed client mTLS certificate.

## 2. Host Environment

| Metric        | Value                                                              |
| ------------- | ------------------------------------------------------------------ |
| Node.js       | `v26.4.0`                                                          |
| Platform      | `win32 10.0.26200 (x64)`                                           |
| CPU           | `11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz` (16 logical cores) |
| System Memory | 31.62 GiB                                                          |

## 3. Workload Summary & Throughput

| Metric                              | Measured Result           |
| ----------------------------------- | ------------------------- |
| Simulated Agents                    | 1,000                     |
| Rounds per Agent                    | 5                         |
| Concurrency                         | 100 in-flight requests    |
| Total Requests                      | 5,000                     |
| Succeeded (HTTP 200/2xx)            | 5,000                     |
| Failed Requests                     | 0                         |
| Total Elapsed Wall Time             | 4087.40 ms (4.09 s)       |
| Sustained Throughput                | **1223.27 req/s**         |
| DB Transactions / Queries Executed  | 5,000 tx / 50,000 queries |
| Redis Publishes / Prometheus Writes | 5,000 / 5,000             |

## 4. CPU & Memory Utilization

_(Measured for the single Node.js process running both the Fastify mTLS ingest server and the 1,000 concurrent TLS client agents.)_

| Resource Metric                    | Measured Result |
| ---------------------------------- | --------------- |
| User CPU Time                      | 4047.00 ms      |
| System CPU Time                    | 703.00 ms       |
| Total Process CPU Time             | 4750.00 ms      |
| Single-Core Equivalent Utilization | 116.21%         |
| Baseline Process RSS               | 125.64 MiB      |
| Peak Process RSS                   | **365.50 MiB**  |
| Baseline Heap Used                 | 29.90 MiB       |
| Peak Heap Used                     | **72.05 MiB**   |
| Peak External Buffers              | 9.31 MiB        |

## 5. End-to-End Request Latency (ms)

| Phase                                  | Count | Min    | Avg    | p50       | p90    | p95        | p99        | Max    |
| -------------------------------------- | ----- | ------ | ------ | --------- | ------ | ---------- | ---------- | ------ |
| Overall (All 5,000 requests)           | 5000  | 21.37  | 80.58  | **28.59** | 289.78 | **294.17** | **300.38** | 400.59 |
| Round 1 (Cold mTLS Handshake + Ingest) | 1000  | 162.28 | 286.80 | 289.78    | 298.84 | 300.38     | 356.52     | 400.59 |
| Rounds 2-5 (Keep-Alive mTLS Ingest)    | 4000  | 21.37  | 29.03  | 28.28     | 33.81  | 37.48      | 40.97      | 43.93  |

## 6. Capacity & Production Sizing Takeaways

- At steady-state keep-alive mTLS connections, p95 latency stays at **37.48 ms** across 1,000 concurrently active agents on one process while keeping peak process RSS at **365.50 MiB** (well within the Helm `ingest` chart `512Mi` request / `1Gi` limit).
- Cold mTLS connection bursts (Round 1 full ECDSA P-256 handshake across 1,000 agents) complete with p95 **300.38 ms**; deploying `ingest` behind the Helm HPA (`minReplicas: 2, maxReplicas: 10`) absorbs fleet reconnect storms cleanly alongside PgBouncer transaction pooling for PostgreSQL writes.
