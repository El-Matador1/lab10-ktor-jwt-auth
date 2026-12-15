package com.example.auth

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.Serializable

@Serializable
data class LoginRequest(val username: String, val password: String)

@Serializable
data class LoginResponse(val token: String, val username: String, val role: String)

@Serializable
data class RegisterRequest(val username: String, val password: String)

fun Route.authRoutes() {
    route("/api/auth") {
        post("/register") {
            val request = call.receive<RegisterRequest>()
            if (request.username.isBlank() || request.password.length < 6) {
                call.respond(
                    HttpStatusCode.BadRequest,
                    mapOf("error" to "Username cannot be blank and password must be at least 6 characters")
                )
                return@post
            }
            val created = UserRepository.create(request.username, request.password)
            if (created == null) {
                call.respond(
                    HttpStatusCode.Conflict,
                    mapOf("error" to "Username already exists")
                )
                return@post
            }
            val token = JwtConfig.generateToken(created)
            call.respond(HttpStatusCode.Created, LoginResponse(token, created.username, created.role))
        }

        post("/login") {
            val request = call.receive<LoginRequest>()
            val user = UserRepository.findByUsername(request.username)

            if (user == null || !UserRepository.validatePassword(user, request.password)) {
                call.respond(
                    HttpStatusCode.Unauthorized,
                    mapOf("error" to "Invalid username or password")
                )
                return@post
            }

            val token = JwtConfig.generateToken(user)
            call.respond(LoginResponse(token, user.username, user.role))
        }

        authenticate("auth-jwt") {
            get("/me") {
                val principal = call.principal<JWTPrincipal>()
                val username = principal?.payload?.getClaim("username")?.asString()
                val role = principal?.payload?.getClaim("role")?.asString()
                val userId = principal?.payload?.getClaim("userId")?.asInt()
                call.respond(
                    mapOf(
                        "userId" to (userId?.toString() ?: ""),
                        "username" to (username ?: ""),
                        "role" to (role ?: "")
                    )
                )
            }
        }
    }
}
