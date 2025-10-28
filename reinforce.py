import random
from multiprocessing import Process, Manager

import detect
import simulate


# Hyperparameters
POPULATION = 8
GENERATION = 2
NOISE_STD = {  # Both initial values and ranges matter in our case
    "SCAN_THRESHOLD": 20,
    "DOS_THRESHOLD": 50,
    "TIME_INTERVAL_SCAN": 5,
    "TIME_INTERVAL_DOS": 5
}
LEARNING_RATE = 0.4

# Weights
TP_WEIGHT = 1.1
FP_WEIGHT = 1
FN_WEIGHT = 1.1
DIFF_WEIGHT = 0.8

# Parameter Ranges
PARAM_RANGES = {
    "SCAN_THRESHOLD": (2, 100),
    "DOS_THRESHOLD": (10, 500),
    "TIME_INTERVAL_SCAN": (1, 20),
    "TIME_INTERVAL_DOS": (1, 20)
}


def clamp_params(p):
    cp = p.copy()
    for i, (lo, hi) in PARAM_RANGES.items():
        cp[i] = max(lo, min(hi, cp[i]))  # Ensure the value is within range
    return cp


def score_params(parameters):
    manager = Manager()  # Manager process so parent process can access child process' objects
    shared_alerts = manager.list()
    shared_classes = manager.list()

    detect.clear_state()
    simulate.clear_state()
    detect.set_params(parameters)

    p1 = Process(target=detect.start_sniffing, args=(shared_alerts,))
    p2 = Process(target=simulate.simulation, args=(shared_classes,))
    p1.start()
    p2.start()
    p2.join()
    p1.terminate()
    p1.join()  # Wait for simulation to end then stop sniffing

    alerts = list(shared_alerts)
    classes = list(shared_classes)
    diffs = []
    manager.shutdown()

    tp = 0
    diff = 0
    fp = 0
    fn = 0

    if alerts == classes:
        tp = len(alerts)
    else:
        for i in range(min(len(alerts), len(classes))):
            a = alerts[i]
            c = classes[i]
            if a != c:
                diffs.append((i, a, c))
        diff += len(diffs)
        if len(alerts) > len(classes):
            fp += (len(alerts) - len(classes))
        elif len(alerts) < len(classes):
            fn += (len(classes) - len(alerts))
        tp += (len(alerts) - diff - fp - fn)

    reward = TP_WEIGHT * tp - FP_WEIGHT * fp - FN_WEIGHT * fn - DIFF_WEIGHT * diff

    return reward


# Generate random population around center with gaussian distribution
def rand_population(center_params, size):
    pop = []
    for i in range(size):
        candidate = {}
        for j in center_params:
            sigma = NOISE_STD.get(j)
            candidate[j] = center_params[j] + int(round(random.gauss(0, sigma)))
        candidate = clamp_params(candidate)
        pop.append(candidate)
    return pop


def train():
    initial_params = detect.get_params()
    center = initial_params.copy()
    best_params = center
    best_score = score_params(best_params)

    for i in range(GENERATION):
        population = rand_population(center, POPULATION)
        for j in population:
            score = score_params(j)
            if score > best_score:
                best_score = score
                best_params = j

        if best_params != center:
            for k in center.copy():
                center[k] = int(round((1 - LEARNING_RATE) * center[k] + LEARNING_RATE * best_params[k]))
            center = clamp_params(center)

    print(f"Training complete best params: {best_params}")
    # detect.set_params(best_params)


if __name__ == "__main__":
    train()
