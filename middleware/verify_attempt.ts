import type { AppHandler } from '../lib/context.ts';
import { policyOf } from '../lib/context.ts';
import { notAnAttempt } from '../lib/login_attempt.ts';

const WHY = {
    shape: 'The query does not look like a key or code; judged as a plain visit.',
    'not-a-page': 'The query came with a request that does not open a page; judged as a plain visit.',
} as const;

// Decides whether the query is an attempt to log in (lib/login_attempt.ts).
// When it is not, the key and code are dropped here, before the lockout and
// every check that compares or counts them: the request goes on as a visit
// that presents nothing, so an address already let in is let in, and any
// other is refused without that counting as a wrong key.
export const verifyAttempt: AppHandler = (req, res) => {
    const { logger, visitorKey, visitorTOTP, queryText } = res.locals;
    const why = notAnAttempt(queryText, visitorKey, visitorTOTP, policyOf(res), req.headers);
    if (why === null) return;
    logger.queue(WHY[why]);
    res.locals.visitorKey = '';
    res.locals.visitorTOTP = '';
};
