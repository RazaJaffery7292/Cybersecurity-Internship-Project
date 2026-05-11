var express = require('express')
var helmet = require('helmet')
var validator = require('validator')
var bcrypt = require('bcrypt')
var jwt = require('jsonwebtoken')
var winston = require('winston')

var app = express()

app.use(helmet())

const logger = winston.createLogger({
    level: 'info',
    format: winston.format.json(),
    transports: [
        new winston.transports.Console(),
        new winston.transports.File({ filename: 'security.log' })
    ]
})

app.get('/', function (request, response) {

    logger.info("Home page accessed")

    response.send('Hello World!')
})

app.get('/validate', function (request, response) {

    let email = "test@gmail.com"

    logger.info("Email validation route accessed")

    if (!validator.isEmail(email)) {
        logger.warn("Invalid email attempt")
        return response.status(400).send("Invalid Email")
    }

    response.send("Valid Email")
})

app.get('/hash', async function (request, response) {

    let password = "mypassword123"

    logger.info("Password hashing route accessed")

    try {
        const hashedPassword = await bcrypt.hash(password, 10)

        logger.info("Password hashed successfully")

        response.send("Hashed Password: " + hashedPassword)
    }
    catch (err) {
        logger.error("Hashing error")
        response.status(500).send("Error hashing password")
    }
})

app.get('/token', function (request, response) {

    logger.info("Token generation route accessed")

    const user = {
        id: 1,
        name: "testuser"
    }

    const token = jwt.sign(user, "secretkey", { expiresIn: "1h" })

    logger.info("JWT token generated")

    response.send(token)
})

app.get('/verify', function (request, response) {

    const token = request.query.token

    logger.info("Token verification route accessed")

    if (!token) {
        logger.warn("No token provided")
        return response.status(400).send("Token is required")
    }

    try {
        const decoded = jwt.verify(token, "secretkey")

        logger.info("Token verified successfully")

        response.send({
            message: "Token is valid",
            data: decoded
        })
    }
    catch (err) {
        logger.error("Invalid token attempt")
        response.status(401).send("Invalid Token")
    }
})

app.listen(5000, function () {
    logger.info("Server started on localhost:5000")
    console.log("Node app is running at localhost:5000")
})