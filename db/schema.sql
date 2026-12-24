-- AI-NwIDS database objects (SQL Server).
-- Safe to re-run: every table is created only if it does not exist yet,
-- so your existing CyberSecurityMemory data is never touched.
-- Column names match what memory.py / impact_simulator.py already use.

IF DB_ID('CyberSecurityMemory') IS NULL CREATE DATABASE CyberSecurityMemory;
GO
USE CyberSecurityMemory;
GO

IF OBJECT_ID('dbo.Packets') IS NULL
CREATE TABLE dbo.Packets (
    PacketID INT IDENTITY PRIMARY KEY,
    SourceIP NVARCHAR(64), DestinationIP NVARCHAR(64),
    Protocol INT, SourcePort INT, DestinationPort INT, PacketLength INT,
    CaptureTime DATETIME2 DEFAULT SYSDATETIME());

IF OBJECT_ID('dbo.Incidents') IS NULL
CREATE TABLE dbo.Incidents (
    IncidentID INT IDENTITY PRIMARY KEY,
    AttackType NVARCHAR(100), SourceIP NVARCHAR(64), DestinationIP NVARCHAR(64),
    Severity NVARCHAR(20), Confidence FLOAT, Description NVARCHAR(MAX),
    Timestamp DATETIME2 DEFAULT SYSDATETIME());

IF OBJECT_ID('dbo.DetectionResults') IS NULL
CREATE TABLE dbo.DetectionResults (
    DetectionID INT IDENTITY PRIMARY KEY,
    IncidentID INT, ModelName NVARCHAR(100), Prediction NVARCHAR(100),
    Confidence FLOAT, ShapExplanation NVARCHAR(MAX),
    Timestamp DATETIME2 DEFAULT SYSDATETIME());

IF OBJECT_ID('dbo.AttackPatterns') IS NULL
CREATE TABLE dbo.AttackPatterns (
    PatternID INT IDENTITY PRIMARY KEY,
    AttackType NVARCHAR(100), PatternDescription NVARCHAR(MAX),
    KeyFeatures NVARCHAR(MAX), OccurrenceCount INT DEFAULT 0);

IF OBJECT_ID('dbo.DigitalTwinResults') IS NULL
CREATE TABLE dbo.DigitalTwinResults (
    TwinResultID INT IDENTITY PRIMARY KEY,
    IncidentID INT, AttackType NVARCHAR(100),
    SourceIP NVARCHAR(64), DestinationIP NVARCHAR(64),
    ImpactScore FLOAT, ImpactLevel NVARCHAR(20),
    AffectedNodes NVARCHAR(MAX), ImpactPath NVARCHAR(MAX),
    SimulationDescription NVARCHAR(MAX),
    SimulationTime DATETIME2 DEFAULT SYSDATETIME());

-- NEW: mitigation recommendations shown on the dashboard
IF OBJECT_ID('dbo.Mitigations') IS NULL
CREATE TABLE dbo.Mitigations (
    MitigationID INT IDENTITY PRIMARY KEY,
    IncidentID INT NOT NULL, AttackType NVARCHAR(100),
    Priority INT, Action NVARCHAR(400), Detail NVARCHAR(MAX),
    Target NVARCHAR(64), Status NVARCHAR(20) DEFAULT 'Recommended',
    CreatedAt DATETIME2 DEFAULT SYSDATETIME());
GO

-- NEW: lets the dashboard show ongoing attacks (an incident is reused for
-- the same attacker/victim/attack, so without these the "latest alert"
-- would never change while an attack continues).
IF COL_LENGTH('dbo.Incidents', 'LastSeen') IS NULL
    ALTER TABLE dbo.Incidents ADD LastSeen DATETIME2 NULL;
IF COL_LENGTH('dbo.Incidents', 'HitCount') IS NULL
    ALTER TABLE dbo.Incidents ADD HitCount INT NULL;
GO
UPDATE dbo.Incidents SET LastSeen = Timestamp WHERE LastSeen IS NULL;
UPDATE dbo.Incidents SET HitCount = 1 WHERE HitCount IS NULL;
GO

-- AI-generated mitigation recommendations
IF OBJECT_ID('dbo.AIMitigationDecisions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AIMitigationDecisions (
        DecisionID INT IDENTITY(1,1) PRIMARY KEY,
        IncidentID INT NOT NULL,
        AttackType NVARCHAR(100) NOT NULL,
        Action NVARCHAR(50) NOT NULL,
        RiskLevel NVARCHAR(20) NOT NULL,
        TargetIP VARCHAR(45) NULL,
        DurationSeconds INT NOT NULL DEFAULT 0,
        Reasoning NVARCHAR(MAX) NOT NULL,
        EvidenceUsed NVARCHAR(MAX) NULL,
        RequiresManualReview BIT NOT NULL DEFAULT 1,
        DecisionSource NVARCHAR(30) NOT NULL,
        ModelName NVARCHAR(100) NULL,
        LatencySeconds FLOAT NULL,
        PolicyStatus NVARCHAR(30) NOT NULL DEFAULT 'Pending',
        EnforcementStatus NVARCHAR(30) NOT NULL DEFAULT 'NotExecuted',
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),

        CONSTRAINT FK_AIMitigation_Incident
            FOREIGN KEY (IncidentID)
            REFERENCES dbo.Incidents(IncidentID),

        CONSTRAINT CK_AI_Duration
            CHECK (DurationSeconds BETWEEN 0 AND 3600),

        CONSTRAINT CK_AI_RiskLevel
            CHECK (RiskLevel IN ('low', 'medium', 'high', 'critical'))
    );

    CREATE INDEX IX_AIMitigation_IncidentID
        ON dbo.AIMitigationDecisions(IncidentID);
END;
GO
