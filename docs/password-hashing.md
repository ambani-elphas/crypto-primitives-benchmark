# Password hashing cost study: bcrypt, scrypt and Argon2id

How much does each password-hashing setting cost the server per login, and how much does it cost an attacker who has stolen the database and rents GPUs to crack it? This study measures the first and models the second from published GPU benchmarks and current rental prices.

![Server CPU time per hash against attacker dollars per billion guesses](fig_password_cost.png)

## Method

**Server side (measured).** `src/password_hash_bench.py` times one complete hash (random 16-byte password, fresh 16-byte salt) for each configuration, 15 times, and records the median wall-clock latency and the median CPU time across all threads. The settings are the five equivalent minimums OWASP lists for scrypt and for Argon2id, bcrypt cost 10 to 14, PBKDF2-HMAC-SHA256 at 600,000 iterations, and three stronger Argon2id settings, including RFC 9106's second recommended option. Libraries: `bcrypt` 5.1.0, `argon2-cffi` 25.1.0, and OpenSSL 4.1.1 for scrypt and PBKDF2 via `hashlib`. Machine: a 2-vCPU Intel Xeon @ 2.10 GHz cloud VM, Linux, Python 3.13.

**Attacker side (modelled).** GPU guessing speeds come from published hashcat benchmarks:

- An NVIDIA L40S comparison that ran hashcat on the same bcrypt, scrypt and Argon2id parameter sets ([mimi89999](https://gist.github.com/mimi89999/c4230180104de3de4c441953fee22ea3)). 16 of the 19 rows are direct measurements. Two scrypt rows are extrapolated from a neighbouring measured row using the most attacker-friendly scaling, so they understate the attacker's cost.
- An RTX 4090 at stock clocks for PBKDF2 ([Chick3nman, hashcat 6.2.6](https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd)), scaled from its 999-iteration benchmark to 600,000 iterations.

**Cost.** GPU-hours × rental price. The L40S is priced at $0.38 (cheapest in-stock on-demand) to $1.65 (median on-demand) per GPU-hour, and the RTX 4090 at $0.33 to $0.49 ([getdeploying.com](https://getdeploying.com/gpus/nvidia-l40s), Oct-Dec 2026). Every hash has its own salt, so all costs are **per user**.

## Results

| Configuration | Memory | Login latency | Server CPU | Attacker $ per 10^9 guesses (cheapest - median GPU) | 1 GPU = N server cores |
|---|---|---|---|---|---|
| bcrypt cost=10 *(OWASP min)* | 4 KiB | 77 ms | 76 ms | $29 - $127 | 276 |
| bcrypt cost=12 | 4 KiB | 309 ms | 306 ms | $116 - $503 | 279 |
| bcrypt cost=14 | 4 KiB | 1233 ms | 1225 ms | $463 - $2,010 | 279 |
| scrypt N=2^17 r=8 p=1 *(OWASP)* | 128 MiB | 362 ms | 361 ms | $191 - $830 \* | 199 |
| scrypt N=2^16 r=8 p=2 *(OWASP)* | 64 MiB | 333 ms | 333 ms | $191 - $830 | 184 |
| scrypt N=2^13 r=8 p=10 *(OWASP)* | 8 MiB | 165 ms | 165 ms | $43 - $189 | 400 |
| Argon2id m=46MiB t=1 p=1 *(OWASP)* | 46 MiB | 39 ms | 38 ms | $15 - $63 | 274 |
| Argon2id m=19MiB t=2 p=1 *(OWASP)* | 19 MiB | 27 ms | 26 ms | $15 - $65 | 183 |
| Argon2id m=7MiB t=5 p=1 *(OWASP)* | 7 MiB | 20 ms | 20 ms | $15 - $66 | 140 |
| Argon2id m=64MiB t=3 p=4 *(RFC 9106)* | 64 MiB | 134 ms | 193 ms | $84 - $365 | 243 |
| Argon2id m=128MiB t=2 p=4 | 128 MiB | 188 ms | 299 ms | $105 - $454 | 302 |
| Argon2id m=256MiB t=1 p=4 | 256 MiB | 220 ms | 358 ms | $83 - $361 | 455 |
| PBKDF2-HMAC-SHA256 600k *(OWASP, FIPS only)* | - | 108 ms | 107 ms | $6.21 - $9.22 | 1,575 |

\* extrapolated. All 19 rows, including the other OWASP options, are in `results/password_hashing.csv`, and `python src/password_cost.py results/password_hashing.csv` regenerates the full tables.

"1 GPU = N server cores" is the GPU's guess rate times the server's CPU seconds per hash: how many of your CPU cores one rented GPU replaces. Memory-hard functions exist to push this number down.

### Cost to crack one user's password (one GPU, median rental price)

| Configuration | Password in the top 1M leaked list | 8 random lowercase letters | 8 random letters + digits |
|---|---|---|---|
| bcrypt cost=10 | $0.13 / 5 min | $13 thousand / 334 days | $14 million |
| bcrypt cost=12 | $0.50 / 18 min | $53 thousand / 4 years | $55 million |
| scrypt N=2^17 r=8 p=1 | $0.83 / 30 min | $87 thousand / 6 years | $91 million |
| Argon2id m=19MiB t=2 p=1 | $0.06 / 2 min | $6,773 / 171 days | $7.1 million |
| Argon2id m=64MiB t=3 p=4 | $0.36 / 13 min | $38 thousand / 3 years | $40 million |
| PBKDF2-HMAC-SHA256 600k | <$0.01 / 1 min | $963 / 82 days | $1.0 million |

Times are for one GPU. Renting 100 GPUs divides the time by 100 and leaves the dollar figure the same.

## Findings

1. **No setting saves a common password.** Finding a password from a top-1M leaked list takes one GPU at most 1.2 hours and $2.01, even at bcrypt cost 14, the most expensive setting tested. Hashing parameters only matter for passwords an attacker has to brute-force.
2. **OWASP's five Argon2id minimums really are equivalent.** On the GPU they all run at 6,841-7,232 guesses per second (within 6%). They are also the cheapest modern settings to attack: about $65 per billion guesses, half of bcrypt cost 10. They cost the server only 20-38 ms, so they leave most of a typical login budget unspent.
3. **Per millisecond of server time, bcrypt, scrypt and Argon2id are close.** One L40S replaces 140-455 server cores for Argon2id, 184-400 for scrypt and a steady 276-280 for bcrypt at every cost. At these memory sizes a 48 GB data-centre GPU absorbs the memory requirement, so how much server time you spend matters more than which of the three you pick. PBKDF2 is the outlier: one GPU replaces about 1,575 cores, 3.5-11x more than any of the others.
4. **More memory alone did not help on the GPU.** Argon2id at 256 MiB, t=1 cost the attacker the same as 64 MiB, t=3 ($361 vs $365 per billion guesses) while using 85% more server CPU and 4x the memory. Memory is a strong defence against attackers whose hardware has little of it (ASICs, small GPUs), but against a big-memory GPU, passes over memory (t) mattered as much as size.
5. **bcrypt scales exactly as designed.** Each cost step doubles both the server time and the attacker cost, and the GPU-to-core ratio stays at 276-280 from cost 10 to 14, which also cross-checks the method.

## Recommendation

- **New systems: Argon2id at m=64 MiB, t=3, p=4** (RFC 9106's second option). Here it took 134 ms per login and costs an attacker 5.6x more per guess than the OWASP minimum ($365 vs $65 per billion). Each concurrent login needs 64 MiB, so cap concurrent hashing (a semaphore or worker pool) so that a login flood can't exhaust memory. 32 concurrent logins need 2 GiB.
- **Then tune for your hardware.** Raise t, then m, until a login takes the latency you can afford (100-500 ms is the usual range), on your production servers, not a laptop. Re-run `password_hash_bench.py` there.
- **Memory-constrained:** keep m=19 MiB and raise t. Argon2id's work grows linearly with t at a fixed m.
- **Existing bcrypt systems:** cost 12 or more (309 ms here, $503 per billion guesses). Reject or pre-hash passwords longer than 72 bytes, because many bcrypt implementations silently ignore the rest. Rehash to Argon2id when each user next logs in.
- **scrypt:** N=2^17, r=8, p=1. It was the most expensive setting to attack after bcrypt 13-14, at a similar cost per server-millisecond.
- **PBKDF2:** only where FIPS 140 requires it. At OWASP's 600,000 iterations it is the cheapest setting to attack in this study.
- **Hashing does not protect weak passwords, so also do these:**
  - Block passwords found in breach corpora at signup and password change (NIST SP 800-63B requires this).
  - Rate-limit online guessing.
  - Offer MFA.
  - Consider a pepper kept outside the database, so a database-only leak can't be cracked at all.

## Limitations

- **One cloud VM.** Server timings come from a 2-vCPU VM and vary by a few milliseconds between runs. Production hardware will differ in absolute terms. The ratios between settings are more portable than the milliseconds.
- **Attacker speeds are not my measurements.** They come from public hashcat benchmarks on one GPU model per algorithm family. The L40S and RTX 4090 rows are not directly comparable, and newer GPUs (RTX 5090, H100/B200) are faster. Real cracking rigs run near these benchmark speeds, but hashcat versions and drivers change them by tens of percent.
- **Cracking-time model.** Average-case guesses for uniformly random passwords; real passwords are not uniform. The top-1M row is the realistic case for most users, and it is the one where hashing helps least.
- **Rental prices move week to week.** Owned hardware with cheap power costs less per GPU-hour than renting.
- **Extrapolated rows.** Two scrypt rows (N=2^17 p=1 and N=2^15 p=3) are extrapolated, marked \*, in the attacker-friendly direction.
- **p=4 configurations.** These use several cores per hash, which lowers login latency but not server CPU cost. Both are reported.

## Reproduce

```
pip install -r requirements.txt
cd results
python ../src/password_hash_bench.py --out password_hashing.csv   # about 1-2 minutes
python ../src/password_cost.py password_hashing.csv                # writes generated/password_cost.md + figure
```
GPU speeds and prices live in `GPU_RATES` and `PRICES` at the top of `src/password_cost.py`, each with its source. Update them when better numbers appear.
