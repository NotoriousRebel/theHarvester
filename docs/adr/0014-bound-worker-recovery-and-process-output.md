# Bound worker recovery and process output

The worker drains child output to keep a full pipe from stalling execution. It retains a bounded tail to protect API memory and checks the lifecycle row without rebuilding the evidence projection.

Finalization observes cancellation recorded after the last poll. In recovery, unreadable evidence is isolated to its own run, while a storage failure leaves recovery retryable. A structural check alone cannot prove that a checkpoint can be reconstructed.
