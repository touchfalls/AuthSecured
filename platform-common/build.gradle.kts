plugins {
    `java-library`
}

dependencies {
    compileOnly("org.apache.logging.log4j:log4j-core:2.26.1") { isTransitive = false }
    compileOnly("org.apache.logging.log4j:log4j-api:2.26.1") { isTransitive = false }
    testImplementation("org.apache.logging.log4j:log4j-core:2.26.1") { isTransitive = false }
    testImplementation("org.apache.logging.log4j:log4j-api:2.26.1") { isTransitive = false }
    api(project(":core"))
    implementation(project(":database"))
    implementation("redis.clients:jedis:5.2.0")
    testImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:6.1.3")
    testImplementation("org.mockito:mockito-core:5.11.0")
}
