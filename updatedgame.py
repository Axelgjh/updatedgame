import hashlib
import base58
import time
import random
import multiprocessing as mp

# Base58 characters
chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def calculate_checksum(data: bytes) -> bytes:
    """Return the first 4 bytes of double SHA256 checksum."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]

def generate_random_wif(wif_template: str, missing_positions: list) -> str:
    """Fill missing positions in WIF template with random Base58 chars."""
    fixed_template = list(wif_template)
    random_chars = ''.join(random.choices(chars, k=len(missing_positions)))
    for idx, char in zip(missing_positions, random_chars):
        fixed_template[idx] = char
    return "".join(fixed_template)

def validate_wif(candidate_wif: str) -> bool:
    """Check WIF checksum validity."""
    try:
        decoded = base58.b58decode(candidate_wif)
        version_byte = decoded[:1]
        private_key = decoded[1:-4]
        checksum = decoded[-4:]
        return checksum == calculate_checksum(version_byte + private_key)
    except Exception:
        return False

def worker(wif_template, missing_positions, output_queue, attempts_counter, speed_counter, last_wif):
    batch_size = 100_000
    while True:
        for _ in range(batch_size):
            candidate = generate_random_wif(wif_template, missing_positions)
            with attempts_counter.get_lock():
                attempts_counter.value += 1
            with speed_counter.get_lock():
                speed_counter.value += 1
            last_wif.value = candidate.encode()[:len(last_wif)]

            if validate_wif(candidate):
                output_queue.put(candidate)

def file_writer(output_file, output_queue):
    """Writes found WIFs to file from the queue."""
    while True:
        candidate = output_queue.get()
        with open(output_file, 'a') as f:
            f.write(candidate + '\n')
        print(f"\n✅ Valid WIF Found: {candidate}")

def display_speed(attempts_counter, speed_counter, last_wif, total_combinations):
    while True:
        time.sleep(10)
        with speed_counter.get_lock():
            speed = speed_counter.value
            speed_counter.value = 0
        with attempts_counter.get_lock():
            attempts = attempts_counter.value
        print(f"\r🚀 Speed: {speed:,.0f} attempts/sec | Total Attempts: {attempts:,.0f} / {total_combinations:,.0f} | Last WIF: {last_wif.value.decode(errors='ignore')}", end='', flush=True)

def main():
    wif_template = input("Enter the WIF template with '*' for missing characters: ").strip()
    output_file = 'found.txt'
    missing_positions = [i for i, c in enumerate(wif_template) if c == '*']
    total_combinations = len(chars) ** len(missing_positions)

    print(f"\n🔄 Starting Recovery with {mp.cpu_count()} CPU cores...")
    print(f"🧮 Total Possible Combinations: {total_combinations:,}\n")

    attempts_counter = mp.Value('d', 0.0)
    speed_counter = mp.Value('d', 0.0)
    last_wif = mp.Array('c', len(wif_template))
    output_queue = mp.Queue()

    # Start file writer process
    writer_process = mp.Process(target=file_writer, args=(output_file, output_queue))
    writer_process.daemon = True
    writer_process.start()

    # Start speed display
    speed_process = mp.Process(target=display_speed, args=(attempts_counter, speed_counter, last_wif, total_combinations))
    speed_process.daemon = True
    speed_process.start()

    # Start worker processes
    processes = []
    for _ in range(mp.cpu_count()):
        p = mp.Process(target=worker, args=(wif_template, missing_positions, output_queue, attempts_counter, speed_counter, last_wif))
        p.daemon = True
        p.start()
        processes.append(p)

    # Wait for workers
    for p in processes:
        p.join()

if __name__ == "__main__":
    main()
