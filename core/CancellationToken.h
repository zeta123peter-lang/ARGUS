#pragma once
#include <atomic>
#include <memory>
#include <functional>
#include <QString>

class CancellationToken final {
public:
    void cancel() noexcept { cancelled_.store(true, std::memory_order_relaxed); }
    bool isCancelled() const noexcept { return cancelled_.load(std::memory_order_relaxed); }
private:
    std::atomic_bool cancelled_{false};
};
using CancellationTokenPtr = std::shared_ptr<CancellationToken>;

// Revalidated before each probe; false means the authorization was revoked or
// the authorization store could not be checked (fail closed).
using ScopeGuard = std::function<bool(QString *reason)>;
