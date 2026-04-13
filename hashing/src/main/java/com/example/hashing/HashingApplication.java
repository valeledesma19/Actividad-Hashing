package com.example.hashing;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

@SpringBootApplication
public class HashingApplication {

	public static void main(String[] args) throws Exception {

		SpringApplication.run(HashingApplication.class, args);

		String password = "utn_2026";

		System.out.println("===== MD5 =====");
		testMD5(password);

		System.out.println("\n===== BCRYPT =====");
		testBCrypt(password);

		System.out.println("\n===== ARGON2 =====");
		testArgon2(password);

		System.out.println("\n===== SALT + PEPPER =====");
		testSaltPepper(password);
	}


	public static void testMD5(String password) throws Exception {
		MessageDigest md = MessageDigest.getInstance("MD5");

		byte[] hash1 = md.digest(password.getBytes());
		byte[] hash2 = md.digest(password.getBytes());

		String h1 = bytesToHex(hash1);
		String h2 = bytesToHex(hash2);

		System.out.println("Hash 1: " + h1);
		System.out.println("Hash 2: " + h2);
		System.out.println("¿Son iguales? " + h1.equals(h2));
		System.out.println("Longitud: " + h1.length());
	}


	public static void testBCrypt(String password) {
		int[] rounds = {4, 10, 15};

		for (int r : rounds) {
			long inicio = System.currentTimeMillis();

			BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(r);
			String hash = encoder.encode(password);

			long fin = System.currentTimeMillis();

			System.out.println("\nRounds: " + r);
			System.out.println("Hash: " + hash);
			System.out.println("Tiempo: " + (fin - inicio) + " ms");
		}
	}


	public static void testArgon2(String password) {
		Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(
				16,
				32,
				1,
				65536,
				3
		);
		String hash = encoder.encode(password);

		System.out.println("\nHash Argon2: " + hash);
	}


	public static void testSaltPepper(String password) throws Exception {

		String salt = generarSalt();
		String pepper = "PEPPER_SECRETO_123";

		String combinado = password + salt + pepper;

		MessageDigest md = MessageDigest.getInstance("MD5");
		byte[] hash = md.digest(combinado.getBytes());

		String hashFinal = bytesToHex(hash);

		System.out.println("Password: " + password);
		System.out.println("Salt: " + salt);
		System.out.println("Pepper: " + pepper);
		System.out.println("Hash final: " + hashFinal);

		System.out.println("\nSimulación Base de Datos:");
		System.out.println("usuario | salt | hash");
		System.out.println("vale | " + salt + " | " + hashFinal);
	}


	public static String generarSalt() {
		byte[] salt = new byte[16];
		new SecureRandom().nextBytes(salt);
		return Base64.getEncoder().encodeToString(salt);
	}


	public static String bytesToHex(byte[] bytes) {
		StringBuilder hex = new StringBuilder();
		for (byte b : bytes) {
			hex.append(String.format("%02x", b));
		}
		return hex.toString();
	}
}