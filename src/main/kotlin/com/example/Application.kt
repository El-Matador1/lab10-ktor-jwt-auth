package com.example

import com.example.auth.authRoutes
import com.example.auth.configureJwt
import com.example.repositories.InMemoryTaskRepository
import com.example.repositories.TaskRepository
import com.example.routes.securedTaskRoutes
import com.example.services.TaskService
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.routing.*

fun Application.module(repository: TaskRepository = InMemoryTaskRepository()) {
    val service = TaskService(repository)

    install(ContentNegotiation) {
        json()
    }
    configureJwt()
    routing {
        authRoutes()
        securedTaskRoutes(service)
    }
}

fun main() {
    embeddedServer(Netty, port = 8080, host = "0.0.0.0") {
        module()
    }.start(wait = true)
}
