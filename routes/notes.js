const express = require('express');
const router = express.Router();
const { requireAuth } = require('../middleware/auth');
const { allowRoles } = require('../middleware/roles');
const Note = require('../models/Note');
const User = require('../models/User');
const { body, validationResult } = require('express-validator');

// Create note (authenticated)
router.post('/',
  requireAuth,
  body('title').isLength({ min: 1 }).withMessage('Title required'),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const note = new Note({
        title: req.body.title,
        body: req.body.body || '',
        owner: req.user.id
      });
      await note.save();
      res.status(201).json(note);
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// Read all notes for current user (authenticated)
router.get('/', requireAuth, async (req, res) => {
  try {
    // admins can see all notes if they want
    if (req.user.role === 'admin' && req.query.all === '1') {
      const notes = await Note.find().populate('owner', 'email role');
      return res.json(notes);
    }
    const notes = await Note.find({ owner: req.user.id });
    res.json(notes);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Read one note (must be owner or admin)
router.get('/:id', requireAuth, async (req, res) => {
  try {
    const note = await Note.findById(req.params.id).populate('owner', 'email role');
    if (!note) return res.status(404).json({ message: 'Note not found' });

    // ownership check
    if (note.owner._id.toString() !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Forbidden' });
    }
    res.json(note);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Update note (only owner)
router.put('/:id',
  requireAuth,
  body('title').optional().isLength({ min: 1 }),
  async (req, res) => {
    try {
      const note = await Note.findById(req.params.id);
      if (!note) return res.status(404).json({ message: 'Note not found' });

      if (note.owner.toString() !== req.user.id && req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Forbidden' });
      }

      if (req.body.title !== undefined) note.title = req.body.title;
      if (req.body.body !== undefined) note.body = req.body.body;
      await note.save();
      res.json(note);
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// Delete note (only owner)
router.delete('/:id', requireAuth, async (req, res) => {
  try {
    const note = await Note.findById(req.params.id);
    if (!note) return res.status(404).json({ message: 'Note not found' });

    if (note.owner.toString() !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Forbidden' });
    }

    await note.deleteOne();
    res.json({ message: 'Deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Admin-only example (list users) - shows RBAC usage
router.get('/admin/users', requireAuth, allowRoles('admin'), async (req, res) => {
  const users = await User.find({}, 'email role createdAt');
  res.json(users);
});

module.exports = router;
