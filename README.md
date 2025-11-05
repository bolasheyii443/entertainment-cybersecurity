# Entertainment Cybersecurity

This project implements a comprehensive cybersecurity management system for entertainment industry firms. The smart contract handles client registration, threat assessments, incident response tracking, and compliance monitoring all on the Stacks blockchain.

## What It Does

Security firms can register entertainment organizations as clients with customizable protection tiers (1-5 scale). Each client gets assigned threat levels and compliance status tracking. The platform supports detailed threat assessments with severity scoring (0-10 scale), vulnerability documentation, and actionable recommendations.

Incident response workflows enable real-time tracking of security events from initial report through resolution. Responders document incident types, severity levels, and resolution notes with status updates throughout the lifecycle. The contract enforces authorization so only the assigned firm or responder can modify their respective records.

## Technical Approach

Using three interconnected Clarity maps for data persistence: security-clients for organization profiles, threat-assessments with composite keys linking assessments to clients, and security-incidents for tracking response activities. Auto-incrementing nonces manage unique identifiers across all record types.

Public functions validate input ranges and ownership before state changes, while read-only functions provide transparent access to security data for stakeholders. Built with principal-based authentication patterns common in Clarity development.
