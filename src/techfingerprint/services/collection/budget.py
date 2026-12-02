"""Shared request and decoded-payload budget for a single asset."""

class BudgetExhausted(ValueError):
    pass

class Budget:

    def __init__(self, policy, runner):
        self.policy = policy
        self.runner = runner
        self.requests = 0
        self.bytes = 0

    def begin(self):
        if self.policy.max_requests_per_asset >= 0 and self.requests >= self.policy.max_requests_per_asset:
            raise BudgetExhausted('request budget exhausted')
        if self.bytes >= self.policy.max_total_bytes_per_asset:
            raise BudgetExhausted('byte budget exhausted')
        self.runner.wait_before_operation()
        self.requests += 1

    def end(self):
        self.runner.mark_operation_finished()
