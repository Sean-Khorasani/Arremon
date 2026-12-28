#ifndef MF_OFFLOAD_H
#define MF_OFFLOAD_H

/* Per-worker blocking-work thread pool shared by module async hooks and
 * external-key TLS handshake offload. Jobs run on pool threads; optional
 * done callbacks run on the event-loop thread when mf_offload_drain() is
 * called from the wake eventfd handler. */
void mf_offload_configure(unsigned threads);
int mf_offload_submit(void (*work)(void *arg), void (*done)(void *arg),
                      void *arg);
int mf_offload_defer_done(void (*fn)(void *arg), void *arg);
void mf_offload_attach_epoll(void);
void mf_offload_drain(void);

#endif /* MF_OFFLOAD_H */
