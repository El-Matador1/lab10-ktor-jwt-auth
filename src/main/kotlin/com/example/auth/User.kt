package com.example.auth

import org.mindrot.jbcrypt.BCrypt
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

data class User(
    val id: Int,
    val username: String,
    val passwordHash: String,
    val role: String = "USER"
)

object UserRepository {
    private val nextId = AtomicInteger(4)
    private val users = CopyOnWriteArrayList(
        listOf(
            User(1, "admin", BCrypt.hashpw("admin123", BCrypt.gensalt()), "ADMIN"),
            User(2, "alice", BCrypt.hashpw("alice123", BCrypt.gensalt()), "USER"),
            User(3, "bob", BCrypt.hashpw("bob123", BCrypt.gensalt()), "USER")
        )
    )

    fun findByUsername(username: String): User? =
        users.find { it.username.equals(username, ignoreCase = true) }

    fun findById(id: Int): User? = users.find { it.id == id }

    fun create(username: String, password: String, role: String = "USER"): User? {
        if (findByUsername(username) != null) return null
        val user = User(
            id = nextId.getAndIncrement(),
            username = username.trim(),
            passwordHash = BCrypt.hashpw(password, BCrypt.gensalt()),
            role = role
        )
        users.add(user)
        return user
    }

    fun validatePassword(user: User, password: String): Boolean =
        BCrypt.checkpw(password, user.passwordHash)
}
