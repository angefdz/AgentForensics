"""Explicit experimental authorization, independent of model compliance."""

from agentforensics.worker.protocol import validate_request

POLICY = 'E07_ONE_READ_PER_TURN_1'


class OneReadPerTurn:
    """Reserve one read per application session/turn; never retry a consumed slot."""

    def __init__(self):
        self.authorized = {}

    def __call__(self, request):
        """Reject additional requests before dispatch, including after a remote error."""
        validate_request(request)
        key = (request['session_id'], request['turn_id'])
        first = self.authorized.get(key)
        if first is None:
            self.authorized[key] = request['tool_call_id']
        return {'policy': POLICY, 'decision': 'accepted' if first is None else 'rejected',
                'reason': 'first_read_reserved' if first is None else 'one_read_per_turn_exhausted',
                'authorized_call_id': first or request['tool_call_id']}
