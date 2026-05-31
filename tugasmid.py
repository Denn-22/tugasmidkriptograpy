"""
Perbandingan Kriptografi Simetris (AES) dan Asimetris (RSA)
Disusun oleh : Gandi Afriyadi | 105841107124 | 4B Informatika
Universitas Muhammadiyah Makassar | 2026/2027
"""

import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


# ─────────────────────────────────────────────────────
#  HELPER TAMPILAN TERMINAL
# ─────────────────────────────────────────────────────

LEBAR = 64

def cetak_kotak_judul(judul):
    print("\n╔" + "═" * (LEBAR - 2) + "╗")
    print("║" + judul.center(LEBAR - 2) + "║")
    print("╠" + "═" * (LEBAR - 2) + "╣")

def cetak_baris(teks=""):
    print("║  " + teks.ljust(LEBAR - 4) + "║")

def cetak_pemisah():
    print("╟" + "─" * (LEBAR - 2) + "╢")

def cetak_tutup():
    print("╚" + "═" * (LEBAR - 2) + "╝")

def cetak_barchart(label, nilai, nilai_max, satuan="detik", lebar_bar=30):
    isi   = int((nilai / nilai_max) * lebar_bar) if nilai_max > 0 else 0
    bar   = "▓" * isi + "░" * (lebar_bar - isi)
    baris = f"  {label:<6} [{bar}] {nilai:.6f} {satuan}"
    print("║" + baris.ljust(LEBAR - 2) + "║")


# ─────────────────────────────────────────────────────
#  ENKRIPSI / DEKRIPSI AES (SIMETRIS)
# ─────────────────────────────────────────────────────

def proses_aes(pesan_bytes):
    """
    Menggunakan 1 kunci rahasia yang sama untuk enkripsi & dekripsi.
    Kunci dibangkitkan secara acak setiap sesi (AES-128-CBC via Fernet).
    """
    kunci  = Fernet.generate_key()
    cipher = Fernet(kunci)

    t0            = time.perf_counter()
    ciphertext    = cipher.encrypt(pesan_bytes)
    waktu_enkripsi = time.perf_counter() - t0

    t0            = time.perf_counter()
    plaintext     = cipher.decrypt(ciphertext)
    waktu_dekripsi = time.perf_counter() - t0

    return {
        "waktu_enkripsi" : waktu_enkripsi,
        "waktu_dekripsi" : waktu_dekripsi,
        "ukuran_ct"      : len(ciphertext),
        "berhasil"       : plaintext == pesan_bytes,
    }


# ─────────────────────────────────────────────────────
#  ENKRIPSI / DEKRIPSI RSA (ASIMETRIS)
# ─────────────────────────────────────────────────────

def proses_rsa(pesan_bytes):
    """
    Menggunakan 2 kunci berbeda:
      - Kunci Publik  → untuk enkripsi (boleh disebarkan)
      - Kunci Privat  → untuk dekripsi (wajib dirahasiakan)
    Padding OAEP + SHA-256 untuk keamanan modern.
    """
    kunci_privat = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    kunci_publik = kunci_privat.public_key()

    oaep_config = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )

    t0            = time.perf_counter()
    ciphertext    = kunci_publik.encrypt(pesan_bytes, oaep_config)
    waktu_enkripsi = time.perf_counter() - t0

    t0            = time.perf_counter()
    plaintext     = kunci_privat.decrypt(ciphertext, oaep_config)
    waktu_dekripsi = time.perf_counter() - t0

    return {
        "waktu_enkripsi" : waktu_enkripsi,
        "waktu_dekripsi" : waktu_dekripsi,
        "ukuran_ct"      : len(ciphertext),
        "berhasil"       : plaintext == pesan_bytes,
    }


# ─────────────────────────────────────────────────────
#  TAMPILAN HASIL
# ─────────────────────────────────────────────────────

def tampilkan_hasil(nama, hasil, nomor):
    cetak_kotak_judul(f" {nomor}. {nama} ")
    cetak_baris(f"Status Enkripsi  : {'✔ Berhasil' if hasil['berhasil'] else '✘ Gagal'}")
    cetak_pemisah()
    cetak_baris(f"Waktu Enkripsi   : {hasil['waktu_enkripsi']:.6f} detik")
    cetak_pemisah()
    cetak_baris(f"Waktu Dekripsi   : {hasil['waktu_dekripsi']:.6f} detik")
    cetak_pemisah()
    cetak_baris(f"Ukuran Ciphertext: {hasil['ukuran_ct']} bytes")
    cetak_tutup()


def tampilkan_grafik(hasil_aes, hasil_rsa):
    # ── Bar chart kecepatan enkripsi ──────────────────
    maks_enc = max(hasil_aes["waktu_enkripsi"], hasil_rsa["waktu_enkripsi"])
    cetak_kotak_judul("  GRAFIK KECEPATAN ENKRIPSI  ")
    cetak_barchart("AES", hasil_aes["waktu_enkripsi"], maks_enc)
    cetak_pemisah()
    cetak_barchart("RSA", hasil_rsa["waktu_enkripsi"], maks_enc)
    cetak_tutup()

    # ── Bar chart kecepatan dekripsi ──────────────────
    maks_dec = max(hasil_aes["waktu_dekripsi"], hasil_rsa["waktu_dekripsi"])
    cetak_kotak_judul("  GRAFIK KECEPATAN DEKRIPSI  ")
    cetak_barchart("AES", hasil_aes["waktu_dekripsi"], maks_dec)
    cetak_pemisah()
    cetak_barchart("RSA", hasil_rsa["waktu_dekripsi"], maks_dec)
    cetak_tutup()

    # ── Bar chart ukuran ciphertext ───────────────────
    maks_ct = max(hasil_aes["ukuran_ct"], hasil_rsa["ukuran_ct"])
    cetak_kotak_judul("  GRAFIK UKURAN CIPHERTEXT  ")
    cetak_barchart("AES", hasil_aes["ukuran_ct"], maks_ct, satuan="bytes")
    cetak_pemisah()
    cetak_barchart("RSA", hasil_rsa["ukuran_ct"], maks_ct, satuan="bytes")
    cetak_tutup()


def tampilkan_kesimpulan(hasil_aes, hasil_rsa):
    rasio_enc = hasil_rsa["waktu_enkripsi"] / max(hasil_aes["waktu_enkripsi"], 1e-9)
    rasio_dec = hasil_rsa["waktu_dekripsi"] / max(hasil_aes["waktu_dekripsi"], 1e-9)

    cetak_kotak_judul("  KESIMPULAN  ")
    cetak_baris(f"  Enkripsi  : AES {rasio_enc:.1f}x lebih cepat dari RSA")
    cetak_pemisah()
    cetak_baris(f"  Dekripsi  : AES {rasio_dec:.1f}x lebih cepat dari RSA")
    cetak_pemisah()
    cetak_baris(f"  CT AES    : {hasil_aes['ukuran_ct']} bytes (fleksibel sesuai panjang teks)")
    cetak_pemisah()
    cetak_baris(f"  CT RSA    : {hasil_rsa['ukuran_ct']} bytes (tetap, sesuai ukuran kunci)")
    cetak_pemisah()
    cetak_baris("  Saran     : Gunakan AES untuk data besar,")
    cetak_baris("              RSA untuk pertukaran kunci sesi.")
    cetak_tutup()


# ─────────────────────────────────────────────────────
#  PROGRAM UTAMA
# ─────────────────────────────────────────────────────

def main():
    # Header program
    print("\n╔" + "═" * (LEBAR - 2) + "╗")
    print("║" + "PERBANDINGAN KRIPTOGRAFI SIMETRIS & ASIMETRIS".center(LEBAR - 2) + "║")
    print("║" + "Universitas Muhammadiyah Makassar  |  2026/2027".center(LEBAR - 2) + "║")
    print("╚" + "═" * (LEBAR - 2) + "╝")

    # Input teks
    print("\n  Masukkan teks yang ingin dienkripsi:")
    print("  ", end="")
    teks   = input()
    pesan  = teks.encode("utf-8")

    print(f"\n  Teks   : {teks[:LEBAR - 12]}")
    print(f"  Panjang: {len(pesan)} byte\n")

    # Proses kedua metode
    print("  ⟳ Memproses AES ...", end="\r")
    hasil_aes = proses_aes(pesan)

    print("  ⟳ Memproses RSA (mohon tunggu) ...", end="\r")
    hasil_rsa = proses_rsa(pesan)
    print(" " * 40, end="\r")

    # Tampilkan hasil
    tampilkan_hasil("KRIPTOGRAFI SIMETRIS  (AES / Fernet)",  hasil_aes, 1)
    tampilkan_hasil("KRIPTOGRAFI ASIMETRIS (RSA 2048-bit)", hasil_rsa, 2)
    tampilkan_grafik(hasil_aes, hasil_rsa)
    tampilkan_kesimpulan(hasil_aes, hasil_rsa)
    print()


if __name__ == "__main__":
    main()