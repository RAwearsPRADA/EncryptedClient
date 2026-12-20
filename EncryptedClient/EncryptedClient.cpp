#include <iostream>
#include <asio.hpp>
#include <cstdint>
#include <thread>
#include <sodium.h>
#include "Session.hpp"

using asio::ip::tcp;


void makeReader(tcp::socket& socket, const Session& session) {
	try {
		for (;;) {
			uint32_t replySize = 0;
			asio::read(
				socket,
				asio::buffer(&replySize, sizeof(replySize))
			);

			if (replySize == 0 || replySize > 1024 * 1024) {
				break;
			}

			std::vector<uint8_t> payload(replySize);
			asio::read(
				socket,
				asio::buffer(payload)
			);

			std::string replyMsg = session.decrypt(payload);
			std::cout << "[SERVER] " << replyMsg << "\n\n";

		}
	}
	catch (std::exception& error) {
		std::cout << error.what();
	}
}


int main() {

	if (sodium_init() != 0) {
		std::cerr << "Failed to launch libsodium";
		return -1;
	}

	try {
		asio::io_context io_context;
		tcp::resolver resolver(io_context);
		tcp::socket socket(io_context);

		auto endpoint = resolver.resolve("127.0.0.1", "8080");

		asio::connect(socket, endpoint);

		//Session
		Session session;

		auto client_pk = session.getPublicKey();

		asio::write(socket, asio::buffer(client_pk));

		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> server_pk{};
		asio::read(socket, asio::buffer(server_pk));

		try {
			session.startSession(server_pk);
		}
		catch (std::exception& error) {
			std::cerr << error.what();
			return -1;
		}

		
		//Making new thread for waiting server messages
		std::jthread reader([&socket, &session]() {
			makeReader(socket, session);
		});


		for (;;) {
			std::string message;
			std::getline(std::cin, message);

			if (message.empty()) {
				continue;
			}

			std::vector<uint8_t> encryptedMessage = session.encrypt(message);
			uint32_t messageSize = encryptedMessage.size();

			std::vector<asio::const_buffer> request = {
				asio::buffer(&messageSize, sizeof(messageSize)),
				asio::buffer(encryptedMessage)
			};
			asio::write(socket, request);
		}

	}
	catch (std::exception& error) {
		std::cout << error.what();
		return -1;
	}

	return 0;
}