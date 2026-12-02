require('dotenv').config();

const express = require('express');
const router = express.Router();

const db = require('../db');

const {
  verifyDeviceApiKey
} = require('../middleware/auth');
const { autoCloseExpiredSessions, resolveDeviceId, getLiveSessions } = require('../utils/sessionHelper');
const { parsePositiveInt, insertWithSeqRecovery } = require('../utils/dbHelper');

// =============================================================
// MARK ATTENDANCE FROM ESP32
// =============================================================

router.post('/mark', verifyDeviceApiKey, async (req, res) => {
  const { fingerprintId } = req.body;

  // 1. Validate fingerprint ID
  const studentId = parsePositiveInt(fingerprintId);
  if (!studentId) {
    return res.status(400).json({
      error: 'Valid numeric fingerprintId is required'
    });
  }

  try {
    // Auto-close any expired sessions
    await autoCloseExpiredSessions();

    // Resolve optional device filter (for multi-device classroom isolation)
    const { deviceId: targetDeviceId, invalid, notFound } = await resolveDeviceId(req);
    if (invalid) {
      return res.status(400).json({ error: 'Invalid deviceId' });
    }
    if (notFound) {
      return res.status(404).json({ error: 'Device not registered' });
    }

    // 2. Find currently live attendance session (status = 1, start_time <= now < end_time)
    const liveSessions = await getLiveSessions(targetDeviceId);

    if (liveSessions.length === 0) {
      return res.status(404).json({
        status: 'no_active_session',
        error: 'No active attendance session found or session has not started / has expired'
      });
    }

    if (targetDeviceId === null && liveSessions.length > 1) {
      return res.status(409).json({
        status: 'ambiguous_session',
        error: 'Multiple live sessions are active across different devices. Please include deviceId or macAddress.'
      });
    }

    const session = liveSessions[0];

    // 3. Find student
    const { data: student, error: studentErr } = await db
      .from('STUDENTS')
      .select('stu_ID, name, roll_no')
      .eq('stu_ID', studentId)
      .maybeSingle();

    if (studentErr) throw studentErr;

    if (!student) {
      return res.status(404).json({
        status: 'unknown',
        error: 'Student not found'
      });
    }

    // 4. Verify student is enrolled in this session's subject
    const { data: enrollment, error: enrollErr } = await db
      .from('ENROLLMENTS')
      .select('enroll_ID')
      .eq('stu_ID', student.stu_ID)
      .eq('sub_ID', session.sub_ID)
      .limit(1)
      .maybeSingle();

    if (enrollErr) throw enrollErr;

    if (!enrollment) {
      return res.status(403).json({
        status: 'not_enrolled',
        studentId: student.stu_ID,
        studentName: student.name,
        rollNo: student.roll_no,
        sessionId: session.session_ID,
        error: 'Student is not enrolled in this subject'
      });
    }

    // 5. Check whether attendance is already marked
    const { data: existingAttendance, error: existErr } = await db
      .from('ATTENDANCE')
      .select('status')
      .eq('session_ID', session.session_ID)
      .eq('stu_ID', student.stu_ID)
      .limit(1)
      .maybeSingle();

    if (existErr) throw existErr;

    if (existingAttendance) {
      return res.json({
        status: 'already_marked',
        studentId: student.stu_ID,
        studentName: student.name,
        rollNo: student.roll_no,
        sessionId: session.session_ID
      });
    }

    // 6. Insert attendance
    const { error: insertErr } = await insertWithSeqRecovery('ATTENDANCE', 'attend_ID', {
      session_ID: session.session_ID,
      stu_ID: student.stu_ID,
      time_stamp: new Date().toISOString(),
      status: 'Present'
    });

    if (insertErr) throw insertErr;

    // 7. Success response
    console.log(
      `[ATTENDANCE] Student ${student.stu_ID} (${student.name}) marked Present for session ${session.session_ID}`
    );

    return res.json({
      status: 'marked',
      studentId: student.stu_ID,
      studentName: student.name,
      rollNo: student.roll_no,
      sessionId: session.session_ID
    });

  } catch (err) {
    console.error('[ATTENDANCE] Mark attendance error:', err.message);
    return res.status(500).json({
      error: err.message
    });
  }
});

module.exports = router;
